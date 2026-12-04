"""USB provisioning bundles, TLS pinning verification, CIDATA, and TrueNAS register-blade scripts."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from shutil import which

import pytest
import yaml
from pydantic import ValidationError

from homelab_fleet.domain.planner import build_plan
from homelab_fleet.domain.profiles import resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    BundleSecurityError,
    EnrollmentTicket,
    build_usb_bundle,
    scan_bundle_for_secrets,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    Draft,
    FleetNode,
    LinuxHostConfig,
    TopologyGraph,
    node_kind_defaults,
)

DUMMY_SHA = "a" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly operator@test"


@pytest.fixture
def bash(monkeypatch: pytest.MonkeyPatch) -> str:
    if sys.platform != "win32":
        return "bash"
    git_exec_path = Path(subprocess.check_output(["git", "--exec-path"], text=True).strip())
    git_root = git_exec_path.parents[2]
    monkeypatch.setenv("PATH", str(git_root / "usr" / "bin"), prepend=os.pathsep)
    monkeypatch.setenv("PATH", str(git_exec_path.parents[1] / "bin"), prepend=os.pathsep)
    return str(git_root / "bin" / "bash.exe")


def _write_shell_stub(path: Path, script: str) -> None:
    path.write_bytes(script.encode("utf-8"))
    path.chmod(0o755)


def _run_register_blade(
    bash: str, bundle_dir: Path, bin_dir: Path, *, fallback: bool = False
) -> subprocess.CompletedProcess[str]:
    executable = shlex.quote(Path(sys.executable).as_posix())
    _write_shell_stub(bin_dir / "python3", f'#!/usr/bin/env bash\nexec {executable} "$@"\n')
    system_path = "" if fallback else ":/usr/bin:/bin"
    return subprocess.run(
        [
            bash,
            "-c",
            f'export PATH="$PWD/$1{system_path}"\nexec bash "$2"',
            "register-blade-test",
            bin_dir.name,
            (bundle_dir / "bootstrap/register-blade.sh").as_posix(),
        ],
        cwd=bin_dir.parent,
        capture_output=True,
        text=True,
        check=False,
    )


def test_usb_bundle_builder_hardening_resolved_values_and_secret_scanner() -> None:
    graph = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="v0.4.0", arcus_sha256=DUMMY_SHA)

    # Ubuntu host bundle emits valid YAML autoinstall + positional-arg su + /api/enroll + CIDATA copy
    brain = graph.node_map()["brain-1"]
    resolved_ubuntu = resolve_profile("ubuntu-server-base", profiles, mixins, defaults=node_kind_defaults("linux_host"))
    ticket_ubuntu = EnrollmentTicket(
        token_id="enr-12345678",
        node_id="brain-1",
        hub_url="https://192.168.2.2:8443",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )
    ubuntu_bundle = build_usb_bundle(brain, resolved_ubuntu, req, ticket_ubuntu)
    assert ubuntu_bundle.target_os == "ubuntu"
    assert {
        "meta-data",
        "user-data",
        "network-config",
        "bootstrap/install.sh",
        "bootstrap/homelab-fleet-bootstrap.service",
        "enrollment.json",
        "SHA256SUMS",
    } <= set(ubuntu_bundle.files)
    parsed_userdata = yaml.safe_load(ubuntu_bundle.files["user-data"])
    assert "autoinstall" in parsed_userdata
    assert "identity" not in parsed_userdata["autoinstall"]
    assert parsed_userdata["autoinstall"]["interactive-sections"] == []
    ubuntu_users = parsed_userdata["autoinstall"]["user-data"]["users"]
    assert ubuntu_users[0]["name"] == "operator"
    assert ubuntu_users[0]["lock_passwd"] is True
    assert ubuntu_users[0]["sudo"] == "ALL=(ALL) NOPASSWD:ALL"
    late_copy = parsed_userdata["autoinstall"]["late-commands"][0]
    assert "blkid -L CIDATA" in late_copy
    assert "exit 1" in late_copy
    assert ubuntu_bundle.files["network-config"].startswith("version: 2\n")
    assert "cloud-config.service" in ubuntu_bundle.files["bootstrap/homelab-fleet-bootstrap.service"]
    install_sh = ubuntu_bundle.files["bootstrap/install.sh"]
    assert "/api/enroll" in install_sh
    assert "192.168.2.2:8443" in install_sh
    assert "192.168.2.2:8443:443" not in install_sh
    assert "releases/download/v0.4.0/arcus" in install_sh
    assert '"$1"' in install_sh
    assert "timers.target.wants/agents-sync.timer" in install_sh
    assert "loginctl enable-linger" in install_sh
    assert "launch.py" in install_sh
    assert "LEAF_SPKI_SHA" in install_sh

    # Debian target emits native cloud-init user-data (not Ubuntu Subiquity autoinstall)
    resolved_debian = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"os_family": "debian"},
        defaults=node_kind_defaults("linux_host"),
    )
    debian_bundle = build_usb_bundle(brain, resolved_debian, req, ticket_ubuntu)
    assert debian_bundle.target_os == "debian"
    parsed_debian = yaml.safe_load(debian_bundle.files["user-data"])
    assert "autoinstall" not in parsed_debian
    assert parsed_debian["users"][0]["lock_passwd"] is True
    assert parsed_debian["ssh_pwauth"] is False
    assert any("blkid -L CIDATA" in str(cmd) for cmd in parsed_debian["runcmd"])

    # Loopback HTTP test hub URL skips openssl s_client TLS pin; remote HTTP and malformed hub URLs fail
    local_ticket = ticket_ubuntu.model_copy(update={"hub_url": "http://127.0.0.1:8780"})
    local_bundle = build_usb_bundle(brain, resolved_ubuntu, req, local_ticket)
    assert "openssl s_client" not in local_bundle.files["bootstrap/install.sh"]
    with pytest.raises(ValidationError):
        EnrollmentTicket(
            token_id="enr-12345678",
            node_id="brain-1",
            hub_url="http://192.168.2.2:8780",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        )
    with pytest.raises(ValidationError):
        EnrollmentTicket(
            token_id="enr-12345678",
            node_id="brain-1",
            hub_url="ftp://invalid.local",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        )

    # Raspbian host is refused for Ubuntu autoinstall bundle
    pihole_host = graph.node_map()["pihole-host"]
    resolved_pi = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"os_family": "raspbian"},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="raspbian"):
        build_usb_bundle(pihole_host, resolved_pi, req, ticket_ubuntu.model_copy(update={"node_id": "pihole-host"}))

    # TrueNAS SCALE blade bundle uses resolved.values (including mixin-nvme-cache -> nvme-fast!)
    blade = graph.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        profiles,
        mixins,
        mixin_ids=["mixin-nvme-cache"],
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    ticket_blade = ticket_ubuntu.model_copy(update={"node_id": "truenas-r1-c2"})
    blade_bundle = build_usb_bundle(blade, resolved_blade, req, ticket_blade)
    assert blade_bundle.target_os == "truenas_scale"
    assert '"nvme-fast"' in blade_bundle.files["truenas-seed.json"]
    assert '"post_install_seed"' in blade_bundle.files["truenas-seed.json"]
    assert "/api/enroll" in blade_bundle.files["bootstrap/register-blade.sh"]
    assert "network.configuration.update" in blade_bundle.files["bootstrap/register-blade.sh"]
    assert "user.update" in blade_bundle.files["bootstrap/register-blade.sh"]

    # Injection regressions: dotfiles_repo_url command sub, multiline SSH key, bad hostname, unpinned version
    with pytest.raises(ValidationError):
        BundleRequest(
            ssh_authorized_keys=[DUMMY_PUBKEY],
            arcus_sha256=DUMMY_SHA,
            dotfiles_repo_url="https://example.com/x$(touch${IFS}/tmp/pwned)",
        )
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[f"{DUMMY_PUBKEY}\nbootcmd: [sh]"], arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="latest", arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1\nwrite_files: []", management_ip="192.168.2.70")
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1", management_ip="192.168.2.70", arcus_profile="x'$(touch /tmp/pwned)")

    # Secret scanner blocks private keys, passwords, WireGuard PrivateKey, and JSON secret keys
    fake_openssh_marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"leak.txt": f"{fake_openssh_marker}\nabc"})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"wg0.conf": "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"creds.yml": "password: SuperSecret123"})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"profile.resolved.json": '{"apiToken": "secret-token-leak"}'})
    # Non-JSON content in a .json file with no secret tokens does not crash the scanner
    scan_bundle_for_secrets({"note.json": "not-json-plain-text"})

    # Default Ubuntu bundle includes wireguard-tools + openssl + curl, pins TLS on curl, rejects ssh_user=root
    assert "wireguard-tools" in parsed_userdata["autoinstall"]["packages"]
    assert "openssl" in parsed_userdata["autoinstall"]["packages"]
    assert "--cacert" in install_sh and "--pinnedpubkey" in install_sh
    assert "getent passwd" in install_sh

    root_resolved = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"ssh_user": "root"},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="non-root admin ssh_user"):
        build_usb_bundle(brain, root_resolved, req, ticket_ubuntu)

    # Rejects apt CLI flag injection in packages, leading-hyphen hosts, and invalid ports
    bad_pkg_resolved = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"packages": ["-oDPkg::Pre-Invoke::=id"]},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="Debian package"):
        build_usb_bundle(brain, bad_pkg_resolved, req, ticket_ubuntu)
    for bad_hub in ("https://-evil.com", "https://fleet.home.arpa:0", "https://fleet.home.arpa:99999"):
        with pytest.raises(ValidationError):
            EnrollmentTicket(
                token_id="enr-12345678",
                node_id="brain-1",
                hub_url=bad_hub,
                hub_cert_sha256=DUMMY_SHA,
                expires_at=9999999999.0,
                one_time_token="short-lived-bootstrap-token-value",
            )
    with pytest.raises(ValidationError):
        BundleRequest(
            ssh_authorized_keys=[DUMMY_PUBKEY],
            arcus_sha256=DUMMY_SHA,
            dotfiles_repo_url="https://-evil.com/repo.git",
        )


def test_usb_tls_pin_snippet_enforces_ca_chain_verification_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bash: str
) -> None:
    """Execute generated _tls_pin_snippet against real TLS servers: CA pin must reject spoofed self-signed leaves."""
    import hashlib
    import http.server
    import ssl
    import threading

    from homelab_fleet.domain.provisioning import _tls_pin_snippet

    curl = "curl"
    if sys.platform == "darwin":
        curl_prefix = subprocess.check_output(["brew", "--prefix", "curl"], text=True).strip()
        curl = str(Path(curl_prefix) / "bin" / "curl")
    elif sys.platform == "win32":
        # The Git for Windows curl uses Schannel revocation checks that require a CRL.
        curl = (Path(os.environ["CHOCOLATEYINSTALL"]) / "bin" / "curl.exe").as_posix()
    if sys.platform in {"darwin", "win32"}:
        assert Path(curl).is_file(), "Install the curl package for the live TLS test"
        version = subprocess.check_output([curl, "--version"], text=True)
        assert "OpenSSL/" in version or "LibreSSL/" in version, version

    work = tmp_path
    # Older OpenSSL versions append -addext to the system defaults, which can duplicate basicConstraints.
    openssl_config = work / "openssl.cnf"
    openssl_config.write_bytes(b"[req]\ndistinguished_name = dn\n[dn]\n")
    monkeypatch.setenv("OPENSSL_CONF", openssl_config.as_posix())
    # Generate internal CA, valid hub leaf signed by CA, and attacker self-signed leaf
    ext_cfg = work / "san.cnf"
    ext_cfg.write_text("subjectAltName=IP:127.0.0.1\n", encoding="utf-8")
    # Generate internal Root CA -> Intermediate CA (Caddy `tls internal` / ACME chain) + attacker CA
    ca_ext = work / "ca.cnf"
    ca_ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", encoding="utf-8")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "ca.key"),
            "-out",
            str(work / "ca.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=Homelab-Test-Root-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "inter.key"),
            "-out",
            str(work / "inter.csr"),
            "-subj",
            "/CN=Homelab-Test-Intermediate-CA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "inter.csr"),
            "-CA",
            str(work / "ca.crt"),
            "-CAkey",
            str(work / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "inter.crt"),
            "-days",
            "1",
            "-extfile",
            str(ca_ext),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "inter-leaf.key"),
            "-out",
            str(work / "inter-leaf.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "inter-leaf.csr"),
            "-CA",
            str(work / "inter.crt"),
            "-CAkey",
            str(work / "inter.key"),
            "-CAcreateserial",
            "-out",
            str(work / "inter-leaf.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    # Attacker CA (injected via SSL_CERT_FILE / SSL_CERT_DIR to simulate a rogue system-store CA)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "sys-ca.key"),
            "-out",
            str(work / "sys-ca.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=Simulated-System-Store-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "sys-leaf.key"),
            "-out",
            str(work / "sys-leaf.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "sys-leaf.csr"),
            "-CA",
            str(work / "sys-ca.crt"),
            "-CAkey",
            str(work / "sys-ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "sys-leaf.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "hub.key"),
            "-out",
            str(work / "hub.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "hub.csr"),
            "-CA",
            str(work / "ca.crt"),
            "-CAkey",
            str(work / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "hub.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "evil.key"),
            "-out",
            str(work / "evil.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    hub_chain = work / "hub-chain.pem"
    hub_chain.write_text(
        (work / "hub.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    evil_chain = work / "evil-chain.pem"
    evil_chain.write_text(
        (work / "evil.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    caddy_inter_chain = work / "caddy-inter-chain.pem"
    caddy_inter_chain.write_text(
        (work / "inter-leaf.crt").read_text(encoding="utf-8") + (work / "inter.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    sys_spoof_chain = work / "sys-spoof-chain.pem"
    sys_spoof_chain.write_text(
        (work / "sys-leaf.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    ca_der = subprocess.run(
        ["openssl", "x509", "-in", str(work / "ca.crt"), "-outform", "DER"], check=True, capture_output=True
    ).stdout
    ca_sha = hashlib.sha256(ca_der).hexdigest()
    inter_der = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter.crt"), "-outform", "DER"], check=True, capture_output=True
    ).stdout
    inter_sha = hashlib.sha256(inter_der).hexdigest()
    inter_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter.crt"), "-pubkey", "-noout"], check=True, capture_output=True
    ).stdout
    inter_spki_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=inter_pub, check=True, capture_output=True
    ).stdout
    inter_spki_sha = hashlib.sha256(inter_spki_der).hexdigest()
    hub_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "hub.crt"), "-pubkey", "-noout"], check=True, capture_output=True
    ).stdout
    hub_spki_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=hub_pub, check=True, capture_output=True
    ).stdout
    hub_spki_sha = hashlib.sha256(hub_spki_der).hexdigest()

    fake_sys_capath = work / "sys-capath"
    fake_sys_capath.mkdir()
    sys_hash = subprocess.run(
        ["openssl", "x509", "-hash", "-noout", "-in", str(work / "sys-ca.crt")],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (fake_sys_capath / f"{sys_hash}.0").write_text((work / "sys-ca.crt").read_text(encoding="utf-8"), encoding="utf-8")

    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"ENROLL_OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    def _run_probe(
        chain_file: Path,
        key_file: Path,
        pin_sha: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        httpd = http.server.HTTPServer(("127.0.0.1", 0), _OkHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(chain_file), keyfile=str(key_file))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"https://127.0.0.1:{port}"
            snippet = _tls_pin_snippet(url, pin_sha)
            script = (
                "set -euo pipefail\n"
                "TLS_DIR=$(mktemp -d)\n"
                "trap 'rm -rf \"$TLS_DIR\"' EXIT\n"
                f"{snippet}"
                f'{shlex.quote(curl)} -fsSL "${{CURL_TLS_ARGS[@]}}" "{url}/api/enroll"\n'
            )
            env = {**os.environ, **(extra_env or {})}
            return subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=15, env=env)
        finally:
            httpd.shutdown()
            httpd.server_close()

    # 1. Attacker self-signed leaf + real CA MUST be rejected under CA pin (never sends curl!)
    evil_res = _run_probe(evil_chain, work / "evil.key", ca_sha)
    assert evil_res.returncode != 0
    assert "ENROLL_OK" not in evil_res.stdout

    # 2. Attacker leaf signed by a system-trusted CA (SSL_CERT_FILE/SSL_CERT_DIR) + real CA MUST be rejected!
    sys_spoof_res = _run_probe(
        sys_spoof_chain,
        work / "sys-leaf.key",
        ca_sha,
        extra_env={"SSL_CERT_FILE": str(work / "sys-ca.crt"), "SSL_CERT_DIR": str(fake_sys_capath)},
    )
    assert sys_spoof_res.returncode != 0
    assert "ENROLL_OK" not in sys_spoof_res.stdout

    # 3. Valid hub leaf signed by pinned root CA MUST succeed (survives Caddy leaf renewal)
    ca_ok = _run_probe(hub_chain, work / "hub.key", ca_sha)
    assert ca_ok.returncode == 0, ca_ok.stderr
    assert "ENROLL_OK" in ca_ok.stdout

    # 4. Caddy `tls internal` / ACME [leaf, intermediate] chain pinned by intermediate cert OR SPKI MUST succeed!
    inter_cert_ok = _run_probe(caddy_inter_chain, work / "inter-leaf.key", inter_sha)
    assert inter_cert_ok.returncode == 0, inter_cert_ok.stderr
    assert "ENROLL_OK" in inter_cert_ok.stdout

    inter_spki_ok = _run_probe(caddy_inter_chain, work / "inter-leaf.key", inter_spki_sha)
    assert inter_spki_ok.returncode == 0, inter_spki_ok.stderr
    assert "ENROLL_OK" in inter_spki_ok.stdout

    # 5. Valid hub leaf under direct leaf SPKI pin MUST succeed
    spki_ok = _run_probe(hub_chain, work / "hub.key", hub_spki_sha)
    assert spki_ok.returncode == 0, spki_ok.stderr
    assert "ENROLL_OK" in spki_ok.stdout

    # 6. Reissued leaf with a brand-new keypair signed by intermediate CA succeeds under intermediate pin
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "reissued.key"),
            "-out",
            str(work / "reissued.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "reissued.csr"),
            "-CA",
            str(work / "inter.crt"),
            "-CAkey",
            str(work / "inter.key"),
            "-CAcreateserial",
            "-out",
            str(work / "reissued.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    reissued_chain = work / "reissued-chain.pem"
    reissued_chain.write_text(
        (work / "reissued.crt").read_text(encoding="utf-8") + (work / "inter.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    reissued_inter_ok = _run_probe(reissued_chain, work / "reissued.key", inter_spki_sha)
    assert reissued_inter_ok.returncode == 0, reissued_inter_ok.stderr
    assert "ENROLL_OK" in reissued_inter_ok.stdout
    # Old leaf SPKI pin MUST reject the reissued new-key leaf
    old_leaf_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter-leaf.crt"), "-pubkey", "-noout"],
        check=True,
        capture_output=True,
    ).stdout
    old_leaf_spki_sha = hashlib.sha256(
        subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=old_leaf_pub, check=True, capture_output=True
        ).stdout
    ).hexdigest()
    reissued_old_leaf = _run_probe(reissued_chain, work / "reissued.key", old_leaf_spki_sha)
    assert reissued_old_leaf.returncode != 0
    assert "ENROLL_OK" not in reissued_old_leaf.stdout


def test_usb_bundle_sanitizes_hardware_allowlist_and_validates_zfs_pools() -> None:
    from homelab_fleet.domain.profiles import ProfileError
    from homelab_fleet.domain.provisioning import _sanitize_bundle_hardware

    # Defense-in-depth hardware sanitizer drops unlisted keys even when passed directly
    sanitized = _sanitize_bundle_hardware(
        {
            "fan_policy": "balanced",
            "nics": [{"id": "sfp0", "speed_mbps": 10000, "extra_field": "drop-me"}],
            "unlisted_section": {"note": "should-be-stripped"},
        }
    )
    assert sanitized == {"fan_policy": "balanced", "nics": [{"id": "sfp0", "speed_mbps": 10000}]}

    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    # TrueNAS resolve_profile rejects nested non-appliance hardware keys upfront
    with pytest.raises(ProfileError, match="non-appliance"):
        resolve_profile(
            "blade-truenas-scale",
            default_profiles(),
            default_mixins(),
            overrides={
                "hardware": {
                    "fan_policy": "balanced",
                    "unlisted_section": {"note": "should-be-rejected"},
                },
            },
            params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
            defaults=node_kind_defaults("truenas_blade"),
        )

    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        overrides={
            "hardware": {
                "fan_policy": "balanced",
                "nics": [{"id": "sfp0", "speed_mbps": 10000}],
            },
            "slog_device": "/dev/nvme0n1",
        },
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    blade_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-r8",
            node_id="truenas-r1-c2",
            hub_url="https://192.168.2.2:8443",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        ),
    )
    assert '"fan_policy": "balanced"' in blade_bundle.files["truenas-seed.json"]

    # Invalid ZFS pool name rejected cleanly
    bad_pool_resolved = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        overrides={"zfs_pools": ["tank; rm -rf /"]},
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    with pytest.raises(ValueError, match="invalid ZFS pool name"):
        build_usb_bundle(
            blade,
            bad_pool_resolved,
            BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            EnrollmentTicket(
                token_id="enr-blade-bad",
                node_id="truenas-r1-c2",
                hub_url="https://192.168.2.2:8443",
                hub_cert_sha256=DUMMY_SHA,
                expires_at=9999999999.0,
                one_time_token="short-lived-bootstrap-token-value",
            ),
        )


def test_cidata_mount_script_unescapes_proc_mounts_octal_sequences(tmp_path: Path, bash: str) -> None:
    from homelab_fleet.domain.provisioning import _cidata_copy_script

    script = _cidata_copy_script("/target")
    assert "\\040" in script and "\\011" in script and "\\134" in script
    start = script.index("awk -v d=")
    end = script.index(" /proc/mounts", start)
    # A script file preserves the awk backslashes through Windows argument processing.
    probe = tmp_path / "cidata.sh"
    probe.write_bytes(f"REAL_DEV=/dev/sdb1\n{script[start:end]}\n".encode())
    result = subprocess.run(
        [bash, "--posix", probe.as_posix()],
        input=b"/dev/sdb1 /mnt/ci\\040data\\011tab\\134dir vfat ro 0 0\n",
        check=False,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout == b"/mnt/ci data\ttab\\dirX"
    assert result.stdout.removesuffix(b"X") == b"/mnt/ci data\ttab\\dir"


def test_typed_node_config_precedence_in_planner_and_debian_usb_bundles() -> None:
    import json

    from homelab_fleet.domain.provisioning import _cidata_copy_script
    from homelab_fleet.domain.topology import AuthPolicyEdgeData

    base = default_topology()
    vm_bad = FleetNode(
        id="vm-worker-1",
        label="Worker VM",
        lifecycle="planned",
        profile_id="ubuntu-server-base",
        config=LinuxHostConfig(
            hostname="vm-worker-1",
            os_family="debian",
            management_ip="192.168.2.61",
            ssh_user="root",
            host_node_id="truenas-r1-c1",
        ),
    )
    vm_plan = build_plan(
        base,
        Draft(
            draft_id="vm-mismatch",
            title="Mismatched VM config",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=[*base.nodes, vm_bad], edges=base.edges),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert vm_plan.blocked is True
    mismatch_msgs = [d.message for d in vm_plan.diagnostics if d.code == "PROFILE_CONFIG_MISMATCH"]
    assert any("os_family" in m for m in mismatch_msgs)
    assert any("ssh_user" in m for m in mismatch_msgs)

    resolved_base_ubuntu = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        defaults=node_kind_defaults("linux_host"),
    )
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)
    ticket_vm = EnrollmentTicket(
        token_id="enr-vm-r10",
        node_id="vm-worker-1",
        hub_url="https://192.168.2.2:8443",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )
    with pytest.raises(ValueError, match="non-root"):
        build_usb_bundle(vm_bad, resolved_base_ubuntu, req, ticket_vm)

    vm_debian = vm_bad.model_copy(update={"config": vm_bad.config.model_copy(update={"ssh_user": "debian"})})
    deb_bundle = build_usb_bundle(vm_debian, resolved_base_ubuntu, req, ticket_vm)
    assert deb_bundle.target_os == "debian"
    assert "autoinstall:" not in deb_bundle.files["user-data"]
    assert "SSH_USER=debian" in deb_bundle.files["bootstrap/install.sh"]
    resolved_json = json.loads(deb_bundle.files["profile.resolved.json"])
    assert resolved_json["values"]["os_family"] == "debian"
    assert resolved_json["values"]["ssh_user"] == "debian"
    assert any(p["path"] == "os_family" and p["source_id"] == "node.config" for p in resolved_json["provenance"])

    assert AuthPolicyEdgeData(domain_pattern="vault.home.arpa.").domain_pattern == "vault.home.arpa"
    assert "\\012" in _cidata_copy_script("/target")


def test_truenas_register_blade_fails_loudly_when_admin_ssh_lookup_fails(tmp_path: Path, bash: str) -> None:
    """register-blade.sh must exit non-zero before enrollment if TrueNAS admin SSH user lookup fails."""

    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    resolved = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    bundle = build_usb_bundle(
        blade,
        resolved,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-ssh-fail-check",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "C" * 32,
        ),
    )
    reg_script = bundle.files["bootstrap/register-blade.sh"]
    assert "|| true" not in reg_script

    # Live execution with stub midclt where user.query returns [] -> must exit 1 BEFORE network update or curl
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in bundle.files.items():
        (bundle_dir / rel).write_bytes(content.encode("utf-8"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    net_marker = tmp_path / "net-called"
    midclt_stub = bin_dir / "midclt"
    _write_shell_stub(
        midclt_stub,
        f'#!/usr/bin/env bash\nif [[ "$2" == "user.query" ]]; then echo "[]"; exit 0; fi\n'
        f'if [[ "$2" == "network.configuration.update" ]]; then touch "{net_marker.as_posix()}"; fi\nexit 0\n',
    )
    curl_marker = tmp_path / "curl-called"
    curl_stub = bin_dir / "curl"
    _write_shell_stub(curl_stub, f'#!/usr/bin/env bash\ntouch "{curl_marker.as_posix()}"\nexit 0\n')
    res = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res.returncode != 0
    assert "Failed to resolve TrueNAS admin user" in res.stderr
    assert not net_marker.exists()
    assert not curl_marker.exists()


@pytest.mark.parametrize(
    "fallback",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(sys.platform == "win32", reason="shasum fallback uses the Unix Perl utility"),
        ),
    ],
    ids=["default", "shasum"],
)
def test_truenas_register_blade_prefers_truenas_admin_and_pipes_enroll_via_stdin(
    tmp_path: Path, bash: str, fallback: bool
) -> None:
    """register-blade.sh prefers truenas_admin over admin, fails cleanly on midclt error, and uses curl stdin."""

    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-admin-pref",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "D" * 32,
        ),
    )
    reg_sh = bundle.files["bootstrap/register-blade.sh"]
    assert "--data-binary @-" in reg_sh
    assert '-d "$ENROLL_PAYLOAD"' not in reg_sh

    # Also verify Ubuntu install.sh pipes enrollment payload via stdin
    hub = base.node_map()["brain-1"]
    resolved_hub = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        overrides=hub.overrides,
        defaults=node_kind_defaults("linux_host"),
        expected_kind="linux_host",
    )
    hub_bundle = build_usb_bundle(
        hub,
        resolved_hub,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-hub-stdin",
            node_id=hub.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "E" * 32,
        ),
    )
    assert "--data-binary @-" in hub_bundle.files["bootstrap/install.sh"]
    assert '-d "$ENROLL_PAYLOAD"' not in hub_bundle.files["bootstrap/install.sh"]

    # Live stub test 1: legacy admin listed before truenas_admin -> must update UID 300 AND preserve existing SSH key!
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in bundle.files.items():
        (bundle_dir / rel).write_bytes(content.encode("utf-8"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uid_log = tmp_path / "updated-uid.txt"
    ssh_payload_log = tmp_path / "ssh-payload.json"
    call_order_log = tmp_path / "call-order.txt"
    curl_stdin_log = tmp_path / "curl-stdin.txt"
    existing_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingAdminKeyMustStay operator@existing"
    users_json = f'[{{"username":"admin","id":1}},{{"username":"truenas_admin","id":300,"sshpubkey":"{existing_key}"}}]'
    midclt_stub = bin_dir / "midclt"
    _write_shell_stub(
        midclt_stub,
        f"#!/usr/bin/env bash\n"
        f'echo "midclt:$2" >> "{call_order_log.as_posix()}"\n'
        f'if [[ "$2" == "user.query" ]]; then echo \'{users_json}\'; exit 0; fi\n'
        'if [[ "$2" == "user.update" ]]; then\n'
        f'  echo "$3" > "{uid_log.as_posix()}"\n'
        f'  echo "$4" > "{ssh_payload_log.as_posix()}"\n'
        "  exit 0\nfi\n"
        f"exit 0\n",
    )
    curl_stub = bin_dir / "curl"
    _write_shell_stub(
        curl_stub,
        f'#!/usr/bin/env bash\necho "curl" >> "{call_order_log.as_posix()}"\n'
        f'cat > "{curl_stdin_log.as_posix()}"\nexit 0\n',
    )
    if fallback:
        for command in ("bash", "cat", "dirname", "env", "mktemp", "rm", "shasum"):
            executable = which(command)
            assert executable is not None, f"Missing test dependency: {command}"
            (bin_dir / command).symlink_to(executable)
    res_ok = _run_register_blade(bash, bundle_dir, bin_dir, fallback=fallback)
    assert res_ok.returncode == 0, res_ok.stderr
    assert uid_log.read_text(encoding="utf-8").strip() == "300"
    merged_keys = ssh_payload_log.read_text(encoding="utf-8")
    assert existing_key in merged_keys and DUMMY_PUBKEY in merged_keys
    # Appliance mutations complete BEFORE burning the one-time enrollment token (SPEC §6 retryability)!
    order = call_order_log.read_text(encoding="utf-8").splitlines()
    assert order == ["midclt:user.query", "midclt:network.configuration.update", "midclt:user.update", "curl"]
    assert ("enr_tok_" + "D" * 32) in curl_stdin_log.read_text(encoding="utf-8")
    assert not (bundle_dir / "enrollment.json").exists()

    # Re-running after enrollment.json was consumed prints a clear recovery message instead of silent exit
    res_missing_enroll = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res_missing_enroll.returncode != 0
    assert "profiles.reset-enrollment" in res_missing_enroll.stderr

    # Live stub test 2: failed midclt network.configuration.update leaves enrollment.json intact & retryable!
    (bundle_dir / "enrollment.json").write_text(bundle.files["enrollment.json"], encoding="utf-8", newline="\n")
    call_order_log.unlink()
    _write_shell_stub(
        midclt_stub,
        "#!/usr/bin/env bash\n"
        f'echo "midclt:$2" >> "{call_order_log.as_posix()}"\n'
        'if [[ "$2" == "user.query" ]]; then\n'
        f'  printf \'[{{"id": 300, "username": "truenas_admin", "sshpubkey": "{existing_key}"}}]\'\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$2" == "network.configuration.update" ]]; then exit 1; fi\n'
        "exit 0\n",
    )
    res_net_fail = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res_net_fail.returncode != 0
    assert call_order_log.read_text(encoding="utf-8").splitlines() == [
        "midclt:user.query",
        "midclt:network.configuration.update",
    ]
    assert (bundle_dir / "enrollment.json").exists(), "enrollment.json must stay intact for retry when midclt fails"

    # Fixing midclt and re-running the exact same bundle succeeds end-to-end without re-minting the USB!
    call_order_log.unlink()
    _write_shell_stub(
        midclt_stub,
        "#!/usr/bin/env bash\n"
        f'echo "midclt:$2" >> "{call_order_log.as_posix()}"\n'
        'if [[ "$2" == "user.query" ]]; then\n'
        f'  printf \'[{{"id": 300, "username": "truenas_admin", "sshpubkey": "{existing_key}"}}]\'\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
    )
    res_retry_ok = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res_retry_ok.returncode == 0, res_retry_ok.stderr
    assert call_order_log.read_text(encoding="utf-8").splitlines() == [
        "midclt:user.query",
        "midclt:network.configuration.update",
        "midclt:user.update",
        "curl",
    ]
    assert not (bundle_dir / "enrollment.json").exists()

    # Live stub test 3: tampered bundle file fails SHA256SUMS check BEFORE any midclt or curl call!
    (bundle_dir / "enrollment.json").write_text(bundle.files["enrollment.json"], encoding="utf-8", newline="\n")
    call_order_log.unlink()
    (bundle_dir / "truenas-seed.json").write_text(
        bundle.files["truenas-seed.json"] + " ", encoding="utf-8", newline="\n"
    )
    res_tamper = _run_register_blade(bash, bundle_dir, bin_dir, fallback=fallback)
    assert res_tamper.returncode != 0
    assert not call_order_log.exists()
    (bundle_dir / "truenas-seed.json").write_text(bundle.files["truenas-seed.json"], encoding="utf-8", newline="\n")

    # Live stub test 4: failing midclt user.query exits non-zero WITHOUT Python traceback
    (bundle_dir / "enrollment.json").write_text(bundle.files["enrollment.json"], encoding="utf-8", newline="\n")
    _write_shell_stub(midclt_stub, "#!/usr/bin/env bash\nexit 1\n")
    res_fail = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res_fail.returncode != 0
    assert "Traceback" not in res_fail.stderr

    # scan_bundle_for_secrets rejects embedded enr_tok_* values inside shell scripts (only enrollment.json allows value)
    leaked_files = dict(bundle.files)
    leaked_files["bootstrap/register-blade.sh"] += "\n# enr_tok_" + "E" * 32 + "\n"
    with pytest.raises(BundleSecurityError, match="fleet-enrollment-token"):
        scan_bundle_for_secrets(leaked_files)


def test_truenas_allowlist_t3_override_sync_and_register_blade_non_json_safety(tmp_path: Path, bash: str) -> None:
    """TrueNAS allowlist rejects case/extra keys, t3 overrides sync with config, and register-blade handles bad JSON."""
    import json

    from homelab_fleet.domain.profiles import NodeProfile

    # 1. Case-variant / unlisted keys blocked on TrueNAS profiles
    for bad_key in ("Packages", "apt_packages", "post_init_script", "init_scripts"):
        with pytest.raises(ValidationError, match="non-appliance"):
            NodeProfile(
                id="bad-tn-key",
                title="Bad TrueNAS Key",
                node_kind="truenas_blade",
                values={bad_key: "nope"},
            )

    # 2. Override on t3-desktop contradicting typed balance_weight triggers PROFILE_CONFIG_MISMATCH error
    base = default_topology()
    t3_node = base.node_map()["t3-desktop"]
    conflicting_t3 = t3_node.model_copy(update={"overrides": {"balance_weight": "prefer"}})
    plan = build_plan(
        base,
        Draft(
            draft_id="t3-override-mismatch",
            title="Conflicting T3 override",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[conflicting_t3 if n.id == "t3-desktop" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert plan.blocked
    assert any(d.code == "PROFILE_CONFIG_MISMATCH" and "balance_weight" in d.message for d in plan.diagnostics)

    # 3. brain-1 seed profile resolution & USB bundle agree on keep_lightweight=True
    brain = base.node_map()["brain-1"]
    resolved_brain = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        overrides=brain.overrides,
        defaults=node_kind_defaults("linux_host"),
        expected_kind="linux_host",
    )
    assert resolved_brain.values["keep_lightweight"] is True
    hub_bundle = build_usb_bundle(
        brain,
        resolved_brain,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-brain-lw",
            node_id=brain.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "F" * 32,
        ),
    )
    assert json.loads(hub_bundle.files["profile.resolved.json"])["values"]["keep_lightweight"] is True

    # 4. register-blade.sh checks TLS pin before midclt and handles non-JSON midclt stdout without traceback
    blade = base.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    https_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-tls-order",
            node_id=blade.id,
            hub_url="https://fleet.home.arpa",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "G" * 32,
        ),
    )
    https_script = https_bundle.files["bootstrap/register-blade.sh"]
    assert https_script.index("openssl s_client") < https_script.index("network.configuration.update")

    http_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-badjson",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "H" * 32,
        ),
    )
    bundle_dir = tmp_path / "badjson-bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in http_bundle.files.items():
        (bundle_dir / rel).write_bytes(content.encode("utf-8"))
    bin_dir = tmp_path / "badjson-bin"
    bin_dir.mkdir()
    midclt_stub = bin_dir / "midclt"
    _write_shell_stub(midclt_stub, '#!/usr/bin/env bash\necho "Error: not authenticated"\nexit 0\n')
    res_bad = _run_register_blade(bash, bundle_dir, bin_dir)
    assert res_bad.returncode != 0
    assert "Invalid JSON returned by midclt user.query" in res_bad.stderr
    assert "Traceback" not in res_bad.stderr
