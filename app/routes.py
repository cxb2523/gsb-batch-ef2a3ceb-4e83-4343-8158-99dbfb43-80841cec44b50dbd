import os
import logging
import requests
from requests.auth import AuthBase
import time
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Request, BackgroundTasks, Body
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.templating import Jinja2Templates

from .config import Config
from .data_store import (
    get_registries, get_registry_by_name, cache_repositories, get_cached_repositories,
    create_scan_job, get_scan_job, update_scan_job, store_scan_results
)
from .scan_control import (
    scan_cancellations,
    JOB_CANCELLED, JOB_TIMEOUT, JOB_COMPLETED, JOB_FAILED,
    JOB_QUEUED, JOB_IN_PROGRESS, JOB_CANCELLING,
    TERMINAL_JOB_STATUSES,
)
from .registry import (
    format_size, fetch_repositories, fetch_repository_tags,
    fetch_tag_details, delete_tag, delete_repository, get_auth
)
from .registry_auth import registry_request_options

logger = logging.getLogger(__name__)

main_router = APIRouter()
api_router = APIRouter()

# Configure Jinja2 templates and provide a Flask-compatible url_for helper for
# the existing templates (they use url_for('static', filename='...')).
templates_dir = os.path.join(os.path.dirname(__file__), "..", "templates")
templates = Jinja2Templates(directory=templates_dir)


def _url_for(name, **kwargs):
    if name == "static":
        return f"/static/{kwargs['filename']}"
    return f"/{name}"


templates.env.globals["url_for"] = _url_for

# Limit concurrent scans so heavy operations don't starve the registry or workers.
# Additional scan requests are queued and executed when a slot frees up.
SCAN_WORKERS = int(getattr(Config, 'SCAN_WORKERS', 2))
scan_executor = ThreadPoolExecutor(max_workers=SCAN_WORKERS, thread_name_prefix="trivy-scan-")

# Retry configuration for scans that fail due to transient registry contention
# (e.g. a concurrent docker push/pull is modifying the image).
SCAN_RETRIES = int(getattr(Config, 'SCAN_RETRIES', 3))
SCAN_RETRY_DELAY = int(getattr(Config, 'SCAN_RETRY_DELAY', 5))


@main_router.get("/", response_class=HTMLResponse)
def index(request: Request):
    registries = get_registries()
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "registries": registries,
            "read_only": Config.READ_ONLY,
            "version": request.app.state.VERSION,
            "built_by": Config.BUILT_BY,
        },
    )


@api_router.get("/registries")
def api_registries():
    """Get list of configured registries"""
    registries = get_registries()
    # Don't expose credentials
    safe_registries = []
    for reg in registries:
        # Handle both string and dictionary formats
        if isinstance(reg, str):
            safe_registries.append({
                "name": reg,
                "api": "http://registry:5000",  # Default for development
                "url": "registry:5000",
                "isAuthEnabled": False,
                "default": True,
                "bulkOperationsEnabled": False,
                "vulnerabilityScan": {
                    "enabled": False,
                    "scanner": "trivy",
                    "scannerUrl": ""
                }
            })
        else:
            vuln_scan = reg.get("vulnerabilityScan", {})
            safe_registries.append({
                "name": reg["name"],
                "api": reg["api"],
                "url": reg.get("api", "").replace("http://", "").replace("https://", ""),
                "isAuthEnabled": reg.get("isAuthEnabled", False),
                "allowHttp": reg.get("allowHttp") is True,
                "skipTlsVerify": reg.get("skipTlsVerify") is True,
                "default": reg.get("default", False),
                "bulkOperationsEnabled": reg.get("bulkOperationsEnabled", False),
                "vulnerabilityScan": {
                    "enabled": vuln_scan.get("enabled", False),
                    "scanner": vuln_scan.get("scanner", "trivy"),
                    "scannerUrl": vuln_scan.get("scannerUrl", "")
                }
            })
    return {"registries": safe_registries}


@api_router.get("/repositories/{registry_name}")
def api_repositories(registry_name: str):
    """Get repositories for a specific registry"""
    logger.info(f"Fetching repositories for registry: {registry_name}")
    registry = get_registry_by_name(registry_name)
    if not registry:
        logger.warning(f"Registry not found: {registry_name}")
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    # Always fetch fresh data (no caching)
    auth = get_auth(registry)
    repos, error = fetch_repositories(registry["api"], auth)

    if error:
        logger.error(f"Error fetching repositories from {registry_name}: {error}")
        return JSONResponse({"error": error}, status_code=500)

    logger.info(f"Found {len(repos)} repositories in {registry_name}")
    return {"repositories": repos}


@api_router.get("/tags/{registry_name}/{repo:path}")
def api_tags(registry_name: str, repo: str):
    """Get tags for a repository"""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    auth = get_auth(registry)
    tags = fetch_repository_tags(registry["api"], repo, auth)

    return {"tags": tags}


@api_router.get("/tag-details/{registry_name}/{repo:path}/{tag}")
def api_tag_details(registry_name: str, repo: str, tag: str):
    """Get details for a specific tag"""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    auth = get_auth(registry)
    details = fetch_tag_details(registry["api"], repo, tag, auth)

    return details


@api_router.delete("/delete/tag/{registry_name}/{repo:path}/{tag}")
def api_delete_tag(registry_name: str, repo: str, tag: str):
    """Delete a tag"""
    if Config.READ_ONLY:
        logger.warning(f"Delete attempt in read-only mode: {repo}:{tag}")
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"success": False, "error": "Registry not found"}, status_code=404)

    logger.info(f"Deleting tag {repo}:{tag} from {registry_name}")
    auth = get_auth(registry)
    success, error = delete_tag(registry["api"], repo, tag, auth)

    if success:
        logger.info(f"Successfully deleted {repo}:{tag}")
        return {"success": True}
    else:
        logger.error(f"Failed to delete {repo}:{tag}: {error}")
        return JSONResponse({"success": False, "error": error}, status_code=500)


@api_router.delete("/delete/repo/{registry_name}/{repo:path}")
def api_delete_repo(registry_name: str, repo: str):
    """Delete entire repository"""
    if Config.READ_ONLY:
        logger.warning(f"Repository delete attempt in read-only mode: {repo}")
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"success": False, "error": "Registry not found"}, status_code=404)

    logger.info(f"Deleting repository {repo} from {registry_name}")
    auth = get_auth(registry)
    success, error, deleted, total = delete_repository(registry["api"], repo, auth)

    if success:
        logger.info(f"Successfully deleted {repo}: {deleted}/{total} tags")
        return {"success": True, "deleted": deleted, "total": total}
    else:
        logger.error(f"Failed to delete {repo}: {error}")
        return JSONResponse({"success": False, "error": error}, status_code=500)


@api_router.post("/bulk-operation")
def api_bulk_operation(data: dict = Body(...)):
    """Execute bulk cleanup operation"""
    if Config.READ_ONLY:
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry_name = data.get("registry")

    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"success": False, "error": "Registry not found"}, status_code=404)

    registry_name = data.get("registry")
    repo_pattern = data.get("repoPattern", "*")
    older_than_days = data.get("olderThanDays")
    keep_min = data.get("keepMin", 0)
    tag_pattern = data.get("tagPattern")
    dry_run = data.get("dryRun", True)

    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"success": False, "error": "Registry not found"}, status_code=404)

    auth = get_auth(registry)
    repos, error = fetch_repositories(registry["api"], auth)

    if error:
        return JSONResponse({"success": False, "error": error}, status_code=500)

    import re

    # Filter repos by pattern
    if repo_pattern and repo_pattern != "*":
        pattern = repo_pattern.replace("*", ".*")
        repos = [r for r in repos if re.match(pattern, r)]

    results = []
    failures = []
    for repo in repos:
        tags = fetch_repository_tags(registry["api"], repo, auth)
        tags_to_delete = []

        for tag in tags:
            details = fetch_tag_details(registry["api"], repo, tag, auth)

            # Check tag pattern
            if tag_pattern and not re.match(tag_pattern, tag):
                continue

            # Check age
            if older_than_days and details.get("created"):
                created = datetime.fromisoformat(details["created"].replace("Z", "+00:00"))
                cutoff = datetime.now(created.tzinfo) - timedelta(days=older_than_days)
                if created > cutoff:
                    continue

            tags_to_delete.append(tag)

        # Keep minimum tags
        if keep_min > 0 and len(tags_to_delete) > len(tags) - keep_min:
            tags_to_delete = tags_to_delete[:len(tags) - keep_min]

        if tags_to_delete:
            results.append({"repo": repo, "tags": tags_to_delete, "count": len(tags_to_delete)})

            if not dry_run:
                for tag in tags_to_delete:
                    deleted, error = delete_tag(registry["api"], repo, tag, auth)
                    if not deleted:
                        # A failed deletion used to be discarded, so the caller
                        # was told the cleanup succeeded while nothing was removed.
                        failures.append({"repo": repo, "tag": tag, "error": error})

    return {"success": True, "results": results, "failures": failures, "dryRun": dry_run}


@api_router.post("/registry/bulk-operations")
def api_toggle_bulk_operations(data: dict = Body(...)):
    """Toggle bulk operations for a registry"""
    if Config.READ_ONLY:
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry_name = data.get("registry")
    enabled = data.get("enabled", False)

    from .data_store import update_registry_bulk_ops
    success = update_registry_bulk_ops(registry_name, enabled)

    if success:
        return {"success": True}
    else:
        return JSONResponse({"success": False, "error": "Failed to update registry"}, status_code=500)


@api_router.post("/registry/config")
def api_update_registry_config(data: dict = Body(...)):
    """Update registry configuration"""
    if Config.READ_ONLY:
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry_name = data.get("registry")

    from .data_store import update_registry_config
    success = update_registry_config(registry_name, data)

    if success:
        if Config.USE_ENV_CONFIG:
            return {"success": True, "message": "Configuration updated in memory. Using environment variable - changes will be lost on restart. Update REGISTRIES env var to persist."}
        else:
            return {"success": True, "message": "Configuration saved to file and persisted."}
    else:
        return JSONResponse({"success": False, "error": "Failed to update registry"}, status_code=500)


def _scanner_unavailable_message(scanner_type, scanner_url):
    """Name the setup that is missing, not merely that something failed."""
    if scanner_url and scanner_url not in ("builtin", ""):
        return (
            f"The {scanner_type} server at {scanner_url} is not reachable. Check that it "
            "is running and that vulnerabilityScan.scannerUrl is correct."
        )
    if scanner_type == "trivy":
        return (
            "The Trivy CLI is not available in this environment. Run the container image "
            "(which bundles it), install the Trivy CLI, or set "
            "vulnerabilityScan.scannerUrl to a remote Trivy server."
        )
    return f"The {scanner_type} scanner is not available in this environment."


def _is_cancelled_result(result):
    """True for a scanner result that records a user cancellation."""
    return isinstance(result, dict) and (
        result.get("cancelled") is True or result.get("status") == JOB_CANCELLED
    )


def _is_timeout_result(result):
    """True for a scanner result that records a timeout (child killed)."""
    return isinstance(result, dict) and (
        result.get("timeout") is True or result.get("status") == JOB_TIMEOUT
    )


def _cancelled_scan_result(message="Scan cancelled by user"):
    return {
        "error": message,
        "status": JOB_CANCELLED,
        "cancelled": True,
        "permanent": False,
    }


def _run_scan_job(job_id, registry, repo, tag, cancel_event=None):
    """Background scan worker.

    Retries are for transient registry contention only. A scanner that is not
    installed, or any error the scanner marks permanent, fails immediately
    instead of burning the retry budget on something that cannot succeed.

    Cancellation and timeout are terminal lifecycle states: by the time the
    scanner returns those results its Trivy child tree has been terminated
    and the local cache lock released. The worker records the distinct
    ``cancelled``/``timeout`` job statuses, never retries them and never writes
    them to the vulnerability result cache.
    """
    update_scan_job(job_id, status=JOB_IN_PROGRESS)
    try:
        from .scanners.factory import get_scanner

        # Cancelled while the job was still queued on the pool (the cancel
        # request can land before the worker thread starts).
        if cancel_event is not None and cancel_event.is_set():
            update_scan_job(job_id, status=JOB_CANCELLED, error="Scan cancelled by user")
            return

        vuln_config = registry.get("vulnerabilityScan") or {}
        scanner_type = vuln_config.get("scanner", "trivy")
        scanner_url = vuln_config.get("scannerUrl") or "builtin"

        # Honour the registry's configured scanner. This was hardcoded to the
        # built-in Trivy binary, so a configured remote Trivy server was silently
        # ignored for single-image scans.
        scanner = get_scanner(scanner_type, scanner_url)
        registry_url = registry["api"]

        if not scanner.health_check():
            message = _scanner_unavailable_message(scanner_type, scanner_url)
            logger.error(f"[Scan {job_id}] {message}")
            update_scan_job(job_id, status=JOB_FAILED, error=message)
            return

        result = None
        attempts = 0

        for attempt in range(1, SCAN_RETRIES + 1):
            attempts = attempt
            if cancel_event is not None and cancel_event.is_set():
                result = _cancelled_scan_result()
                break

            logger.info(f"[Scan {job_id}] Scanning {registry_url}/{repo}:{tag} (attempt {attempt}/{SCAN_RETRIES})")
            # Pass the signal positionally so scanner fakes accepting *args
            # keep working; the real scanners name the parameter cancel_event.
            result = scanner.scan_image(registry_url, repo, tag, cancel_event)

            # Terminal lifecycle outcomes from the scanner's subprocess manager.
            if _is_cancelled_result(result) or _is_timeout_result(result):
                break

            if not (isinstance(result, dict) and result.get("error")):
                break

            logger.warning(f"[Scan {job_id}] Attempt {attempt} failed: {result['error']}")
            if result.get("permanent"):
                break
            if attempt < SCAN_RETRIES:
                delay = SCAN_RETRY_DELAY * attempt
                if cancel_event is not None:
                    # Cancel-aware backoff: wake immediately on cancel rather
                    # than sleeping through the whole retry delay.
                    if cancel_event.wait(delay):
                        result = _cancelled_scan_result()
                        break
                else:
                    time.sleep(delay)

        if _is_cancelled_result(result):
            logger.info(f"[Scan {job_id}] Cancelled after {attempts} attempt(s)")
            update_scan_job(
                job_id,
                status=JOB_CANCELLED,
                error=result.get("error") if isinstance(result, dict) else "Scan cancelled by user",
            )
            # A cancelled scan must never populate the vulnerability result
            # cache: neither the in-memory map nor the per-image JSON file.
        elif _is_timeout_result(result):
            logger.error(f"[Scan {job_id}] Timed out after {attempts} attempt(s)")
            update_scan_job(
                job_id,
                status=JOB_TIMEOUT,
                error=result.get("error") if isinstance(result, dict) else "Scan timed out",
            )
            # A timeout is an execution failure (the child was killed), not a
            # vulnerability report, so it is not cached either.
        elif isinstance(result, dict) and result.get("error"):
            logger.error(f"[Scan {job_id}] Failed after {attempts} attempt(s): {result['error']}")
            update_scan_job(job_id, status=JOB_FAILED, error=result["error"])
        else:
            logger.info(f"[Scan {job_id}] Completed")
            store_scan_results(registry["name"], repo, tag, result)
            update_scan_job(job_id, status=JOB_COMPLETED, result=result)
    except Exception as e:
        logger.error(f"[Scan {job_id}] Error: {str(e)}")
        update_scan_job(job_id, status=JOB_FAILED, error=str(e))
    finally:
        # The cancellation token is only needed for this job's lifetime.
        scan_cancellations.unregister(job_id)


@api_router.get("/scanner-status/{registry_name}")
def api_scanner_status(registry_name: str):
    """Whether the configured scanner is usable, so this can be reported up front."""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    vuln_config = registry.get("vulnerabilityScan") or {}
    scanner_type = vuln_config.get("scanner", "trivy")
    scanner_url = vuln_config.get("scannerUrl") or "builtin"

    try:
        from .scanners.factory import get_scanner

        available = bool(get_scanner(scanner_type, scanner_url).health_check())
        reason = None if available else _scanner_unavailable_message(scanner_type, scanner_url)
    except Exception as e:
        available = False
        reason = str(e)

    return {
        "enabled": bool(vuln_config.get("enabled")),
        "scanner": scanner_type,
        "scannerUrl": scanner_url,
        "available": available,
        "reason": reason,
    }


@api_router.get("/scan/{registry_name}/{repo:path}/{tag}")
def api_scan_image(registry_name: str, repo: str, tag: str, background_tasks: BackgroundTasks):
    """Queue an async vulnerability scan"""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    job_id = create_scan_job(registry_name, repo, tag)
    # Register the cancellation token before scheduling so a cancel request
    # that races ahead of worker startup is still remembered and honoured.
    cancel_event = scan_cancellations.register(job_id)
    # Queued onto the bounded pool so SCAN_WORKERS actually limits concurrency.
    # Starlette's background thread pool is far larger, which made the documented
    # knob a no-op.
    background_tasks.add_task(
        scan_executor.submit, _run_scan_job, job_id, registry, repo, tag, cancel_event
    )

    logger.info(f"Queued scan job {job_id} for {registry_name}/{repo}:{tag}")
    return {"scanId": job_id, "status": JOB_QUEUED}


@api_router.post("/scan/{scan_id}/cancel")
@api_router.post("/scan-cancel/{scan_id}")
def api_scan_cancel(scan_id: str):
    """Request cancellation of a queued or running scan.

    The signal is cooperative: the Trivy runner observes it while waiting for
    the cache lock or while the child process runs, terminates the Trivy
    process tree and releases the lock, after which the job settles on
    ``status="cancelled"``. The two paths are aliases: the RESTful one nests
    under the scan resource, the hyphenated one mirrors ``/scan-status``.
    """
    job = get_scan_job(scan_id)
    if not job:
        return JSONResponse({"error": "Scan job not found"}, status_code=404)

    current_status = job.get("status")
    if current_status in TERMINAL_JOB_STATUSES:
        return {
            "scanId": scan_id,
            "status": current_status,
            "cancelRequested": False,
            "message": f"Scan already finished with status '{current_status}'",
        }

    requested = scan_cancellations.request_cancel(scan_id)
    logger.info(f"Cancel requested for scan job {scan_id} (live token={requested})")
    return {
        "scanId": scan_id,
        "status": JOB_CANCELLING,
        "cancelRequested": requested,
    }


@api_router.get("/scan-status/{scan_id}")
def api_scan_status(scan_id: str):
    """Get status of an async scan job"""
    job = get_scan_job(scan_id)
    if not job:
        return JSONResponse({"error": "Scan job not found"}, status_code=404)

    status = job["status"]
    return {
        "scanId": job["id"],
        "status": status,
        "registry": job["registry_name"],
        "repo": job["repo"],
        "tag": job["tag"],
        "result": job["result"],
        "error": job["error"],
        # The UI uses this to show/hide its Cancel control and to pick the
        # distinct cancelled vs timeout presentation.
        "cancelable": status not in TERMINAL_JOB_STATUSES,
    }


@api_router.post("/test-registry")
def api_test_registry(data: dict = Body(...)):
    """Test registry connection"""
    api = data.get("api")

    if not api:
        return JSONResponse({"success": False, "error": "API URL required"}, status_code=400)

    try:
        auth = get_auth(data)
        response = requests.get(
            f"{api}/v2/_catalog",
            headers=auth if isinstance(auth, dict) else {},
            auth=auth if isinstance(auth, AuthBase) else None,
            timeout=5,
            **registry_request_options(auth),
        )

        if response.status_code == 200:
            return {"success": True}
        else:
            return JSONResponse({"success": False, "error": f"HTTP {response.status_code}"}, status_code=400)
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=400)


@api_router.post("/registry/create")
def api_create_registry(data: dict = Body(...)):
    """Create new registry"""
    if Config.READ_ONLY:
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry = data

    if not registry.get("name") or not registry.get("api"):
        return JSONResponse({"success": False, "error": "Name and API URL required"}, status_code=400)

    # If this is the first registry or marked as default, unset other defaults
    if registry.get("default") or len(Config.REGISTRIES) == 0:
        for reg in Config.REGISTRIES:
            reg["default"] = False
        registry["default"] = True

    Config.REGISTRIES.append(registry)

    if Config.save_registries():
        return {"success": True, "message": "Registry created and saved to file"}
    else:
        return {"success": True, "message": "Registry created (in-memory only - using env config)"}


@api_router.post("/test-scanner")
def api_test_scanner(data: dict = Body(...)):
    """Test scanner connection"""
    url = data.get("url")
    scanner_type = data.get("scanner", "trivy")

    if not url:
        return JSONResponse({"success": False, "error": "Scanner URL required"}, status_code=400)

    try:
        if scanner_type == "trivy":
            response = requests.get(f"{url}/healthz", timeout=5)
        else:
            response = requests.get(f"{url}/health", timeout=5)

        if response.status_code == 200:
            return {"success": True}
        else:
            return JSONResponse({"success": False, "error": f"HTTP {response.status_code}"}, status_code=400)
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=400)


@api_router.post("/registry/vuln-scan")
def api_update_vuln_scan(data: dict = Body(...)):
    """Update vulnerability scanning configuration"""
    if Config.READ_ONLY:
        return JSONResponse({"success": False, "error": "Read-only mode"}, status_code=403)

    registry_name = data.get("registry")
    vuln_config = data.get("vulnerabilityScan")

    from .data_store import update_registry_config
    success = update_registry_config(registry_name, {"vulnerabilityScan": vuln_config})

    if success:
        return {"success": True}
    else:
        return JSONResponse({"success": False, "error": "Failed to update registry"}, status_code=500)


@api_router.post("/scan-all/{registry_name}")
def api_scan_all(registry_name: str):
    """Scan all images in registry based on auto-scan rules"""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"success": False, "error": "Registry not found"}, status_code=404)

    vuln_scan = registry.get("vulnerabilityScan", {})
    if not vuln_scan.get("enabled"):
        return JSONResponse({"success": False, "error": "Vulnerability scanning not enabled"}, status_code=400)

    try:
        from .scanners.factory import get_scanner
        from .data_store import store_scan_results
        import re

        scanner = get_scanner(vuln_scan.get("scanner", "trivy"), vuln_scan.get("scannerUrl"))
        auth = get_auth(registry)
        repos, error = fetch_repositories(registry["api"], auth)

        if error:
            return JSONResponse({"success": False, "error": error}, status_code=500)

        auto_scan_rules = vuln_scan.get("autoScanRules", [])
        scan_latest_only = vuln_scan.get("scanLatestOnly", 1)
        registry_url = registry["api"]
        scanned = 0

        logger.info(f"Starting scan-all for {registry_name}, {len(repos)} repos")

        for repo in repos:
            should_scan = not auto_scan_rules
            if auto_scan_rules:
                for rule in auto_scan_rules:
                    pattern = rule.replace("*", ".*")
                    if re.match(pattern, repo):
                        should_scan = True
                        break

            if not should_scan:
                continue

            tags = fetch_repository_tags(registry["api"], repo, auth)
            for tag in tags[:scan_latest_only]:
                logger.info(f"Scanning {repo}:{tag}")
                result = scanner.scan_image(registry_url, repo, tag)
                logger.debug(f"Scan result for {repo}:{tag}: {result}")
                # Only real reports belong in the vulnerability cache. An
                # error/cancel/timeout marker must not be persisted as if it
                # were a scan result.
                if isinstance(result, dict) and result.get("error"):
                    logger.warning(
                        f"[scan-all] Skipping cache write for {repo}:{tag}: "
                        f"{result.get('status') or 'error'}: {result.get('error')}"
                    )
                    continue
                store_scan_results(registry_name, repo, tag, result)
                scanned += 1

        logger.info(f"Scan-all completed: {scanned} images scanned")
        return {"success": True, "scanned": scanned}
    except Exception as e:
        logger.error(f"Scan all error: {str(e)}")
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)


@api_router.get("/vulnerabilities/{registry_name}")
def api_vulnerabilities(registry_name: str):
    """Get vulnerability scan results"""
    from .data_store import get_scan_results
    results = get_scan_results(registry_name)
    return {"results": results}


@api_router.get("/analytics/{registry_name}")
def api_analytics(registry_name: str):
    """Get analytics for registry"""
    registry = get_registry_by_name(registry_name)
    if not registry:
        return JSONResponse({"error": "Registry not found"}, status_code=404)

    auth = get_auth(registry)
    repos, error = fetch_repositories(registry["api"], auth)

    if error:
        return JSONResponse({"error": error}, status_code=500)

    analytics = []
    total_tags = 0
    total_size = 0

    for repo in repos:
        tags = fetch_repository_tags(registry["api"], repo, auth)
        repo_size = 0

        for tag in tags:
            details = fetch_tag_details(registry["api"], repo, tag, auth)
            repo_size += details.get("size", 0)

        total_tags += len(tags)
        total_size += repo_size

        analytics.append({
            "repo": repo,
            "tags": len(tags),
            "size": repo_size,
            "avgSize": repo_size // len(tags) if len(tags) > 0 else 0
        })

    return {
        "analytics": analytics,
        "totalRepos": len(repos),
        "totalTags": total_tags,
        "totalSize": total_size,
        "avgSize": total_size // total_tags if total_tags > 0 else 0
    }
