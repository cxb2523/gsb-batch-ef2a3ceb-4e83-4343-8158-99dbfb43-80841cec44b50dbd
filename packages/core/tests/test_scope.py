from redcell_core.engine.scope import (
    hosts_in_command, in_scope, is_destructive, target_host,
)


def test_target_host_forms():
    assert target_host("https://app.example.com/path?q=1") == "app.example.com"
    assert target_host("app.example.com:8080") == "app.example.com"
    assert target_host("http://10.1.2.3:80") == "10.1.2.3"
    assert target_host("EXAMPLE.com.") == "example.com"


def test_empty_scope_is_unrestricted():
    assert in_scope("anything.com", []) is True
    assert in_scope("10.0.0.1", None) is True


def test_exact_and_subdomain():
    scope = ["example.com"]
    assert in_scope("example.com", scope) is True
    assert in_scope("https://api.example.com", scope) is True
    assert in_scope("evil.com", scope) is False
    assert in_scope("notexample.com", scope) is False


def test_wildcard():
    scope = ["*.example.com"]
    assert in_scope("api.example.com", scope) is True
    assert in_scope("example.com", scope) is True
    assert in_scope("api.other.com", scope) is False


def test_cidr():
    scope = ["10.0.0.0/16"]
    assert in_scope("10.0.5.9", scope) is True
    assert in_scope("http://10.0.1.1:8080", scope) is True
    assert in_scope("10.1.0.1", scope) is False
    assert in_scope("example.com", scope) is False


def test_out_of_scope_when_unparseable():
    assert in_scope("", ["example.com"]) is False


def test_destructive_matches():
    assert is_destructive("rm -rf /")
    assert is_destructive("rm -rf /*")
    assert is_destructive("sudo rm -fr /etc")
    assert is_destructive("mkfs.ext4 /dev/sda1")
    assert is_destructive("dd if=/dev/zero of=/dev/sda")
    assert is_destructive(":(){ :|:& };:")
    assert is_destructive("shutdown -h now")


def test_destructive_allows_normal_commands():
    assert not is_destructive("nmap -sV 10.0.0.1")
    assert not is_destructive("rm -rf /tmp/scan-output")
    assert not is_destructive("curl -s https://target/api")
    assert not is_destructive("cat /etc/passwd")


# ---- encoded / normalised host forms -------------------------------------

def test_encoded_ipv4_is_canonicalised():
    assert in_scope("2130706433", ["127.0.0.1"]) is True        # decimal
    assert in_scope("0x7f000001", ["127.0.0.1"]) is True        # hex
    assert in_scope("017700000001", ["127.0.0.0/8"]) is True    # octal
    assert in_scope("http://0x7f000001/", ["127.0.0.0/8"]) is True
    assert in_scope("2130706433", ["example.com"]) is False
    assert in_scope("8.8.4.4", ["*.8.8.8.8"]) is False


def test_encoded_scope_entries():
    assert in_scope("10.0.0.5", ["0x0a000000/8"]) is True
    assert in_scope("10.0.0.5", ["167772160/8"]) is True
    assert in_scope("10.0.0.0", ["0x0a000000"]) is True
    assert in_scope("10.0.0.5", ["0x0a000000"]) is False
    assert in_scope("10.0.0.5", ["127.0.0.0/8"]) is False


def test_userinfo_in_url_and_target():
    assert in_scope("http://user:pass@api.example.com/", ["example.com"]) is True
    assert in_scope("http://user:pass@evil.com/", ["example.com"]) is False
    assert target_host("http://user:pass@api.example.com:8443/x") == "api.example.com"
    assert target_host("user@evil.com") == "evil.com"


def test_trailing_dot_forms():
    assert in_scope("api.example.com.", ["example.com"]) is True
    assert in_scope("http://evil.com./", ["example.com"]) is False
    assert in_scope("api.example.com", ["*.example.com."]) is True
    assert in_scope("http://example.com./x", ["example.com."]) is True


def test_ipv6_literals_and_brackets():
    assert in_scope("[2001:db8::1]", ["2001:db8::/32"]) is True
    assert in_scope("[::1]", ["::1"]) is True
    assert in_scope("2001:db8::1", ["[2001:db8::1]"]) is True
    assert in_scope("http://[2001:db8::1]:8080/", ["2001:db8::/32"]) is True
    assert in_scope("http://[2001:db8::2]:80/", ["2001:db8::/32"]) is True
    assert in_scope("[2001:db8::1]:8080", ["2001:db8::/32"]) is True
    assert target_host("[2001:db8::1]:8080") == "2001:db8::1"
    assert in_scope("[2001:db8::1]", ["example.com"]) is False
    assert in_scope("[2001:db9::1]", ["2001:db8::/32"]) is False


def test_cidr_with_url_and_port_entries():
    assert in_scope("10.0.5.9", ["http://10.0.0.0/16"]) is True
    assert in_scope("10.0.5.9", ["10.0.0.0/16"]) is True
    assert in_scope("http://10.0.5.9:8080/x", ["10.0.0.0/16"]) is True
    assert in_scope("10.1.0.1", ["10.0.0.0/16"]) is False


def test_unparseable_target_is_out_of_scope_when_scope_set():
    assert in_scope("", ["example.com"]) is False
    assert in_scope("   ", ["example.com"]) is False
    assert in_scope("not a host", ["example.com"]) is False
    assert in_scope("", []) is True


def test_in_scope_matches_hosts_in_command():
    # whatever hosts_in_command extracts must be judged consistently by in_scope
    scope = ["*.example.com", "10.0.0.0/16", "2001:db8::/32"]
    cmd = ("curl 'http://user:pass@evil.com:8080/x' && "
           "nmap -sV 2130706433 && ssh user@other.org")
    for host in hosts_in_command(cmd):
        assert in_scope(host, scope) is False
    assert in_scope("[2001:db9::9]", scope) is False
    assert in_scope("[2001:db8::9]", scope) is True
    for host, ok in [("https://api.example.com", True), ("10.0.0.5", True),
                     ("[2001:db8::1]", True), ("0x7f000001", False)]:
        assert in_scope(host, scope) is ok


def test_hosts_in_command_normalises_forms():
    assert hosts_in_command("curl http://user:pass@evil.com/") == ["evil.com"]
    assert hosts_in_command("ssh user@evil.com") == ["evil.com"]
    assert hosts_in_command("curl http://[2001:db8::1]:8080/") == ["2001:db8::1"]
    assert hosts_in_command("ping [::1]") == ["::1"]
    assert hosts_in_command("curl http://example.com./x") == ["example.com"]
    assert hosts_in_command("curl http://2130706433/") == ["2130706433"]
    assert hosts_in_command("nmap 0x7f000001") == ["0x7f000001"]


def test_hosts_in_command_ignores_non_hosts():
    assert hosts_in_command("id; ls -la") == []
    assert hosts_in_command("echo hi > out.txt") == []
    assert hosts_in_command("grep 12:30:45 app.log") == []
    assert hosts_in_command("nmap -sV 10.0.0.1") == ["10.0.0.1"]


# ---- destructive equivalent spellings ------------------------------------

def test_destructive_rm_option_forms():
    assert is_destructive("rm -rf /")
    assert is_destructive("rm -fr /")
    assert is_destructive("rm -r -f /")
    assert is_destructive("rm --recursive --force /")
    assert is_destructive("rm -rf -- /")
    assert is_destructive("rm -rf /etc")
    assert not is_destructive("rm -rf /tmp/scan-output")
    assert not is_destructive("rm -rf ./build")


def test_destructive_rm_trailing_slash_and_traversal():
    assert is_destructive("rm -rf //")
    assert is_destructive("rm -rf /./")
    assert is_destructive("rm -rf /etc/../")
    assert is_destructive("rm -rf /tmp/../")
    assert is_destructive("rm -rf '/tmp/../'")
    assert is_destructive("rm -rf /tmp/../etc")
    assert not is_destructive("rm -rf /tmp/scan-output/")


def test_destructive_block_device_writes():
    assert is_destructive("dd if=/dev/zero of=/dev/sda")
    assert is_destructive("dd of='/dev/sda'")
    assert is_destructive("dd if=/dev/zero of=/dev/mmcblk0")
    assert is_destructive("echo x > /dev/sda")
    assert is_destructive("cat x >> /dev/mmcblk0")
    assert not is_destructive("echo hi > /dev/null")
    assert not is_destructive("echo hi > out.txt")
