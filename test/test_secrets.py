"""Secret scanner, scrubber, ReDoS bounds, redaction, and validator non-echo tests."""

from __future__ import annotations

from pathlib import PurePath, PurePosixPath, PureWindowsPath

import pytest
from pydantic import ValidationError

from homelab_fleet.core.paths import scrub_path
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile, resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
)
from homelab_fleet.domain.secrets import assert_no_inline_secrets, redact_sensitive
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    Draft,
    FleetNode,
    GatewayConfig,
    LinuxHostConfig,
    SecretRef,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
)
from homelab_fleet.domain.ui import ui, with_hints

DUMMY_SHA = "a" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly operator@test"


@pytest.mark.parametrize("root", [PurePosixPath("/fleet"), PureWindowsPath("C:/fleet")])
def test_path_redaction_handles_secret_values_across_components(root: PurePath) -> None:
    manifest = "forge.project.toml"
    marker = "example-fixture-secret"
    clean = root / "ordinary" / manifest
    assert scrub_path(clean) == clean.as_posix()

    for raw in (root / "pass=" / marker / manifest, root / f"pass={marker}" / manifest):
        redacted = scrub_path(raw)
        assert marker not in redacted
        assert "[REDACTED]" in redacted


def test_secret_ref_inline_secret_rejection_and_real_redaction() -> None:
    ref = SecretRef(provider="bitwarden", ref="bw://homelab/test")
    assert ref.ref == "bw://homelab/test"
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="-----BEGIN " + "OPENSSH PRIVATE KEY-----")
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="   ")

    # Normalized secret key names are ALL blocked across overrides, params, and profiles
    for secret_key in (
        "PrivateKey",
        "WEBPASSWORD",
        "token",
        "apiToken",
        "api_token",
        "pihole_token",
        "api-key",
        "adminPassword",
        "bearer",
        "credentials",
    ):
        with pytest.raises(ValidationError, match="inline secret"):
            FleetNode(
                id="leak-node",
                label="Leak",
                config=LinuxHostConfig(hostname="leak-box", management_ip="192.168.2.99"),
                overrides={secret_key: "secret-value-123"},
            )

    with pytest.raises(ValidationError, match="inline secret"):
        NodeProfile(
            id="bad-prof",
            title="Bad",
            node_kind="linux_host",
            values={"api_key": "plaintext-key"},
        )
    with pytest.raises(ValueError, match="raw secret material"):
        assert_no_inline_secrets({"note": "PrivateKey = abcdefghijklmnopqrstuvwxyz123456"})

    # Template-substituted secrets in resolve_profile are caught after substitution too
    profiles = {
        "tpl": NodeProfile(
            id="tpl",
            title="Template",
            node_kind="linux_host",
            values={"note": "{prefix} = {val}"},
        )
    }
    with pytest.raises(ValueError, match="raw secret material"):
        resolve_profile("tpl", profiles, {}, params={"prefix": "PrivateKey", "val": "abcdefghijklmnopqrstuvwxyz123456"})

    # URL embedded credentials, query secrets, and string-value secret tokens/tags are rejected & redacted
    for bad_secret_str in (
        "pihole_token=secret123",
        "credentials=hunter2",
        "token=abcdef123456",
        "webhook_secret=mysecret",
        "http://admin:Hunter2Hunter2@192.168.2.50:8000",
        "https://192.168.2.2:8443?token=abc123def",
    ):
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(bad_secret_str)
        assert redact_sensitive(bad_secret_str) == "[REDACTED]"

    with pytest.raises(ValidationError, match="raw secret material"):
        FleetNode(
            id="tag-leak",
            label="Tag Leak",
            config=LinuxHostConfig(hostname="tag-leak", management_ip="192.168.2.99"),
            tags=["pihole_token=super_secret_pihole_token"],
        )
    with pytest.raises(ValidationError, match="raw secret material"):
        AppServiceConfig(
            host_node_id="workstation-1",
            port=9898,
            launch_url="http://admin:Hunter2Hunter2@192.168.2.50:9898",
        )
    with pytest.raises(ValidationError, match="default route"):
        GatewayConfig(management_ip="192.168.2.21", lan_cidr="0.0.0.0/0")

    # redact_sensitive scrubs secret keys and secret values while preserving SecretRef metadata
    scrubbed = redact_sensitive(
        {
            "adminPassword": "hunter2",
            "apiToken": "tok_secret_value",
            "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
            "nested": ["ok", "ghp_1234567890abcdef1234567890"],
        }
    )
    assert scrubbed == {
        "adminPassword": "[REDACTED]",
        "apiToken": "[REDACTED]",
        "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
        "nested": ["ok", "[REDACTED]"],
    }

    base = ui(format="code", group="Net")
    extended = with_hints(base, order=1)
    assert extended == {"x-ui": {"format": "code", "group": "Net", "order": 1}}


def test_secret_scanner_blocks_url_credentials_and_prefixed_tokens() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, redact_sensitive

    for bad_obj in (
        {"secret_ref": "PlaintextMasterPassword123"},
        {"api_token_id": "MyPlaintextApiTokenValue!"},
        {"password_token_id": "Hunter2Plaintext!"},
        {"token_id": "NotValidLowercase!"},
        {"url": "https://:SuperSecretPass@192.168.2.50:8000"},
        {"db": "postgres://admin:SuperSecretPass@192.168.2.2:5432/db"},
        {"ssh": "ssh://root:SuperSecretPass@192.168.2.2"},
        {"ws": "wss://admin:SuperSecretPass@192.168.2.4/websocket"},
        {"redis": "redis://:SuperSecretPass@192.168.2.2:6379"},
        {"action": "badtool_sk-ant-1234567890abcdef1234567890"},
    ):
        with pytest.raises(ValueError):
            assert_no_inline_secrets(bad_obj)

    redacted_ref = redact_sensitive({"provider": "env", "ref": "sk-ant-1234567890abcdef1234567890"})
    assert redacted_ref == {"provider": "env", "ref": "[REDACTED]"}
    assert redact_sensitive("badtool_sk-ant-1234567890abcdef1234567890") == "[REDACTED]"
    assert redact_sensitive({"secret_ref": "PlaintextMasterPassword123"}) == {"secret_ref": "[REDACTED]"}
    assert redact_sensitive({"token_id": "Bad Secret!"}) == {"token_id": "[REDACTED]"}


def test_models_reject_inline_secrets_and_non_http_urls() -> None:
    from homelab_fleet.domain.topology import (
        AuthPolicyEdgeData,
        DnsRecordEdgeData,
        DockerStackConfig,
        HttpUpstreamEdgeData,
        RackDefinition,
        T3EnvironmentConfig,
        bounded_slug,
    )

    with pytest.raises(ValidationError):
        AppServiceConfig(host_node_id="workstation-1", port=8080, launch_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        TrueNasBladeConfig(hostname="truenas-r1-c1", management_ip="192.168.2.4", api_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        UniFiSwitchConfig(management_ip="192.168.2.20", controller_url="data:text/html,xss")
    with pytest.raises(ValidationError):
        FleetNode(
            id="bad-label",
            label="MyApp sk-ant-1234567890abcdef1234567890",
            config=AppServiceConfig(host_node_id="workstation-1", port=8080, launch_url="http://192.168.2.50:8080"),
        )
    with pytest.raises(ValidationError):
        AppServiceConfig(
            host_node_id="workstation-1",
            port=8080,
            launch_url="http://192.168.2.50:8080",
            health_path="/health?token=RealPlaintext123",
        )
    with pytest.raises(ValidationError):
        T3EnvironmentConfig(host_node_id="workstation-1", environment_label="password=Secret123")
    with pytest.raises(ValidationError):
        DockerStackConfig(
            host_node_id="brain-1", compose_project="p", compose_path="/opt/sk-ant-1234567890abcdef1234567890"
        )
    with pytest.raises(ValidationError):
        DnsRecordEdgeData(fqdn="sk-ant-1234567890abcdef1234567890.home.arpa")
    with pytest.raises(ValidationError):
        HttpUpstreamEdgeData(hostname="password=Secret123", upstream_port=8000)
    with pytest.raises(ValidationError):
        AuthPolicyEdgeData(domain_pattern="*.home.arpa", policy="bypass", justification="password=Secret123")
    with pytest.raises(ValidationError):
        RackDefinition(id="rack-bad", name="Rack sk-ant-1234567890abcdef1234567890")
    with pytest.raises(ValidationError):
        Draft(
            draft_id="bad-title",
            title="Secret sk-ant-1234567890abcdef1234567890",
            base_revision=1,
            created_at=1.0,
            graph=default_topology(),
        )
    assert len(bounded_slug("toggle-", "a" * 60, "-1700000000000")) <= 63
    assert len(bounded_slug("host-", "b" * 62)) <= 63


def test_secret_scanner_blocks_cli_headers_webhooks_and_token_metadata_smuggling() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0b21teSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    for secret_sample in (
        "[Peer]\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "Authorization: Basic dG9tbXk6aHVudGVyMnNlY3JldA==",
        "Authorization: Basic QURNSU46QURNSU4=",
        "Authorization: Basic QURNSU46QURNSU4",
        "Authorization: Bearer shorttok",
        "Basic YWRtaW46YWRtaW4=",
        "Basic YTpi",
        "ipmitool -I lanplus -H 192.168.2.5 -U ADMIN -P ADMIN power status",
        "mysql -u root -pSuperSecret123",
        "sshpass -p hunter2-ssh ssh root@192.168.2.10",
        "curl -u admin:hunter2-curl https://nas.lan",
        "wg set wg0 private-key /tmp/secretkey",
        "xoxb-1234567890-1234567890-abcdefghijklmnopqrstuvwx",
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nabc",
        "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
        "passphrase=my-disk-passphrase",
        "123456789:AAH_abcdefghijklmnopqrstuvwxyz123456",
        "https://192.168.2.50:8000/api?auth=SuperSecret123",
        fake_jwt,
        "https://hooks.slack.com/services/T00000001/B00000002/XXXXXXXXXXXXXXXXXXXXXXXX",
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234",
        "https://192.168.2.50:8000#token=SuperSecret123456",
        "nopasswd=hunter2secret",
    ):
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(secret_sample)
        assert redact_sensitive(secret_sample) == "[REDACTED]"

    for bad_key in (
        "preshared_key",
        "authorization",
        "psk",
        "cookie",
        "auth",
        "DB_PASS",
        "pwd",
        "user_pw",
        "wifi_pin",
        "snmp_community",
        "passphrase",
        "privkey",
    ):
        with pytest.raises(ValueError, match="inline secret"):
            assert_no_inline_secrets({bad_key: "raw-secret-value"})

    # Token-metadata fields reject lowercase secret patterns (PATs, API keys, service tokens)
    for meta_key in ("token_id", "enrollment_token_id", "approval_token_id"):
        for smuggled in (
            "ghp_1234567890abcdef1234567890",
            "sk-ant-api03-1234567890abcdef1234567890",
            "sk-proj-1234567890abcdef1234567890",
            "xai-1234567890abcdef1234567890",
            "op_service_account_1234567890abcdef",
        ):
            with pytest.raises(ValueError, match="opaque lowercase token identifier"):
                assert_no_inline_secrets({meta_key: smuggled})
            assert redact_sensitive({meta_key: smuggled}) == {meta_key: "[REDACTED]"}

    # Benign prose and non-secret keys (including gpu_passthrough, pinned, bypass, valid token_id) pass cleanly
    assert_no_inline_secrets(
        {
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "note": "Basic documentation for homelab setup",
            "author": "operator",
            "auth_required": True,
            "gpu_passthrough": True,
            "bypass": False,
            "pinned": True,
            "token_id": "enr-12345678",
        }
    )


def test_secret_scanner_blocks_phc_hashes_truenas_keys_and_raw_wg_private_keys() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, redact_sensitive

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    secret_samples = [
        "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$scrypt$ln=16384,r=8,p=1$c29tZXNhbHQ$hashvalue123456",
        "pbkdf2_sha256$260000$somesalt$hashedoutputvalue123456",
        "1-" + "AbCdEf0123456789" * 4,
        "smbclient //192.168.2.4/tank -U operator%SuperSecret99",
        "pihole setpassword SuperSecret99",
        "pihole -a -p SuperSecret99",
    ]
    for sample in secret_samples:
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample}"
        assert redact_sensitive(sample) == "[REDACTED]"

    with pytest.raises(ValueError, match="raw cryptographic key material"):
        assert_no_inline_secrets({"wg": {"key": raw_wg_priv}}, "hardware")
    assert redact_sensitive({"wg": {"key": raw_wg_priv}}) == {"wg": {"key": "[REDACTED]"}}
    # Public keys remain permitted
    assert_no_inline_secrets({"wireguard_public_key": raw_wg_priv, "ssh_authorized_keys": [DUMMY_PUBKEY]}, "enroll")


def test_secret_scanner_checks_profile_text_yescrypt_wg_keys_and_ssh_comments() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, redact_sensitive
    from homelab_fleet.domain.topology import SecretRef

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    yescrypt = "$y$j9T$AbCdEfGhIjKlMnOpQrStUv$1234567890abcdefghijklmnopqrstuvwxYZ0123456"
    md5crypt = "$1$salt1234$abcdefghijklmnopqrstuv"

    # Profile & mixin title/description reject raw secrets
    with pytest.raises(ValueError, match="raw secret material"):
        NodeProfile(
            id="bad-prof",
            title="Profile",
            node_kind="linux_host",
            description="PAT ghp_1234567890abcdefghijklmnop",
        )
    with pytest.raises(ValueError, match="raw secret material"):
        HardwareMixin(
            id="bad-mixin",
            title="ghp_1234567890abcdefghijklmnop",
            applies_to=["linux_host"],
        )
    with pytest.raises(ValueError, match="raw secret material"):
        HardwareMixin(
            id="bad-mixin-desc",
            title="Clean",
            applies_to=["linux_host"],
            description=f"[Interface]\nPrivateKey = {raw_wg_priv}",
        )

    # Yescrypt, md5-crypt, standalone WG key (even under non-`key` field or SecretRef.ref), and SSH comments
    for sample in (yescrypt, md5crypt, raw_wg_priv):
        assert find_secret_violation(sample) is not None, f"missed {sample}"
        assert redact_sensitive(sample) == "[REDACTED]"

    with pytest.raises(ValueError, match="raw-base64-key"):
        assert_no_inline_secrets({"wireguard": {"private": raw_wg_priv}}, "profile.values")
    with pytest.raises(ValueError, match="never raw secret material"):
        SecretRef(provider="env", ref=raw_wg_priv)
    with pytest.raises(ValueError, match="password-hash"):
        BundleRequest(
            ssh_authorized_keys=[f"{DUMMY_PUBKEY} {yescrypt}"],
            arcus_sha256=DUMMY_SHA,
        )
    with pytest.raises(ValueError, match="raw-base64-key"):
        BundleRequest(
            ssh_authorized_keys=[f"{DUMMY_PUBKEY} {raw_wg_priv}"],
            arcus_sha256=DUMMY_SHA,
        )
    # Public key fields remain permitted
    assert_no_inline_secrets({"wireguard_public_key": raw_wg_priv}, "enroll")
    assert redact_sensitive({"wireguard_public_key": raw_wg_priv}) == {"wireguard_public_key": raw_wg_priv}


def test_secret_scanner_blocks_secret_dict_keys_cli_flags_and_fullwidth_unicode() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    truenas_key = "1-" + "Ab3Cd4Ef5Gh6Ij7K" * 4
    yescrypt = "$y$j9T$AbCdEfGhIjKlMnOpQrStUv$1234567890abcdefghijklmnopqrstuvwxYZ0123456"
    age_key = "AGE-SECRET-KEY-1" + "Q" * 58

    # Secret-bearing dict keys (even with null values or nested inside lists) rejected & redacted
    key_payloads: tuple[JsonValue, ...] = (
        {raw_wg_priv: True},
        {truenas_key: 1},
        {yescrypt: "x"},
        {"password=hunter2": None},
        {"hardware": {"nics": [{"id": "sfp0", raw_wg_priv: 1}]}},
    )
    for payload in key_payloads:
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(payload, "overrides")
        redacted = redact_sensitive(payload)
        assert raw_wg_priv not in str(redacted)
        assert truenas_key not in str(redacted)
        assert yescrypt not in str(redacted)
        assert "hunter2" not in str(redacted)

    # Hyphen-prefixed tokens, expanded CLI flags, AGE keys, JSON-escaped, and fullwidth Unicode NFKC
    for sample in (
        "lab-sk-ant-1234567890abcdef",
        "proj-ghp_1234567890abcdefghijklmnop",
        "ipmitool -I lanplus -H 192.168.2.5 -U ADMIN -PADMIN power status",
        "redis-cli -h 127.0.0.1 -a hunter2 ping",
        "docker login -u operator -p hunter2 ghcr.io",
        "htpasswd -nb admin hunter2",
        "echo 'admin:hunter2' | chpasswd",
        "snmpwalk -v2c -c s3cretcomm 192.168.2.20",
        age_key,
        '{\\"password\\": \\"hunter2\\"}',
        "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44=hunter2",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample}"

    scrubbed = scrub_secrets_in_text(f"err: key lab-sk-ant-1234567890abcdef and {raw_wg_priv}")
    assert "sk-ant-" not in scrubbed and raw_wg_priv not in scrubbed and "[REDACTED]" in scrubbed


def test_secret_scanner_blocks_unicode_zwsp_keys_and_provider_tokens() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    ts_key = "tskey-auth-kQ9xYz1CNTRL-AbCdEfGhIjKlMnOpQrSt"
    fullwidth_pw = "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
    fullwidth_tok = "\uff41\uff50\uff49_\uff54\uff4f\uff4b\uff45\uff4e"
    zwsp_pw = "pass\u200bword"

    bad_dicts: tuple[JsonValue, ...] = (
        {fullwidth_pw: "hunter2"},
        {fullwidth_tok: "abc123def456ghi"},
        {zwsp_pw: "hunter2"},
        {"auth_key": "abcdef0123456789"},
        {"tailscale_authkey": ts_key},
        {"note": ts_key},
        {"passcode": "948271"},
        {"totp_seed": "JBSWY3DPEHPK3PXP"},
        {"recovery_codes": "AAAA-BBBB-CCCC"},
        {"wifi_key": "MyHomeWifiPass"},
    )
    for payload in bad_dicts:
        with pytest.raises(ValueError):
            assert_no_inline_secrets(payload, "overrides")
        redacted = redact_sensitive(payload)
        assert "hunter2" not in str(redacted)
        assert ts_key not in str(redacted)
        assert "abcdef0123456789" not in str(redacted)

    for sample in (
        ts_key,
        "sk_live_1234567890abcdef1234",
        "glpat-1234567890abcdefghij",
        "hf_abcdefghijklmnopqrstuvwxyz1234",
        "https://host/login?password%3Dhunter2",
        "POSTGRES_PASSWORD hunter2",
        f"{zwsp_pw}=hunter2",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample!r}"

    scrubbed = scrub_secrets_in_text(f"bad psk=TopSecretPsk cookie=sess123 {fullwidth_pw}=hunter2 {ts_key}")
    assert "TopSecretPsk" not in scrubbed
    assert "sess123" not in scrubbed
    assert "hunter2" not in scrubbed
    assert ts_key not in scrubbed


def test_secret_scanner_blocks_short_query_keys_confusables_and_pem_bodies() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    for sample in (
        "https://nas.lan/api?user=admin&pass=hunter2",
        "https://router.lan/login?pin=4829",
        "user=admin pass=hunter2",
        "operator pin=4815162342",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey operator pass=Secret99",
        "user:MyPass99@db.home.arpa:5432",
        "g\u0301hp_1234567890abcdefghijklmnop",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert "hunter2" not in scrubbed and "4829" not in scrubbed and "4815162342" not in scrubbed
        assert "Secret99" not in scrubbed and "MyPass99" not in scrubbed

    # Non-secret words containing short-key substrings MUST NOT trigger false positives
    for safe in (
        "https://vault.home.arpa/?policy=bypass&compass=north&alpine=3",
        "operator@box",
    ):
        assert find_secret_violation(safe) is None, f"false positive on {safe!r}"

    raw_wg = "A" * 43 + "="
    bad_dicts: tuple[JsonValue, ...] = (
        {"passw\u043erd": "hunter2"},
        {"bot_tokens": ["x"]},
        {"pincode": "1234"},
        {"mfa_seed": "SEED"},
        {"luks_key": "LUKS"},
        {"mot_de_passe": "secret"},
        {"public_key": [raw_wg]},
    )
    for payload in bad_dicts:
        with pytest.raises(ValueError):
            assert_no_inline_secrets(payload, "overrides")
        assert "hunter2" not in str(redact_sensitive(payload))

    pem_tag = "PRIVATE KEY"
    pem = (
        f"-----BEGIN {pem_tag}-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
        "SUPERSECRETBODYLINE1234567890ABCDEF\n"
        f"-----END {pem_tag}-----"
    )
    scrubbed_pem = scrub_secrets_in_text(f"err: {pem}")
    assert "SUPERSECRETBODYLINE" not in scrubbed_pem and "[REDACTED]" in scrubbed_pem


def test_secret_scrubber_handles_escaped_sequences_and_confusable_keys() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import scrub_secrets_in_text

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    ghp_tok = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    ghp_zwsp_repr = "ghp_\\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    for leaky_text in (
        f"input_value='\\t{ant_key}'",
        f"input_value='\\n{ghp_tok}'",
        f"input_value='{ghp_zwsp_repr}'",
        f"input_value='ghp_\\U0000200b{ghp_tok[4:]}'",
        f"input_value='ghp_\u200b{ghp_tok[4:]}'",
        f"input_value='\\x09{ant_key}'",
        "url: ?pass=hunter2\\n",
    ):
        scrubbed = scrub_secrets_in_text(leaky_text)
        assert "Zq9Xw8Vu7Ts6" not in scrubbed
        assert "A1b2C3d4E5f6" not in scrubbed
        assert "hunter2" not in scrubbed
        assert "[REDACTED]" in scrubbed

    # Non-secret shadow cases stay untouched
    assert scrub_secrets_in_text("") == ""
    assert scrub_secrets_in_text("Basic not-b64!!") == "Basic not-b64!!"
    assert "NOPASSWD: ALL" in scrub_secrets_in_text("ALL=(ALL) NOPASSWD: ALL")
    ssh_line = f"ssh-ed25519 {'A' * 43}= operator@box"
    assert scrub_secrets_in_text(ssh_line) == ssh_line

    confusable_dict: dict[str, JsonValue] = {"passwor\u0501": "hunter2"}
    with pytest.raises(ValueError):
        assert_no_inline_secrets(confusable_dict, "overrides")
    assert redact_sensitive(confusable_dict) == {"passwor\u0501": "[REDACTED]"}


def test_domain_validators_never_echo_raw_secrets_in_errors() -> None:
    from homelab_fleet.domain.secrets import format_validation_error
    from homelab_fleet.domain.topology import (
        parse_http_url,
        validate_cidr,
        validate_hostname,
        validate_ip,
        validate_linux_user,
        validate_slug,
    )

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    raw_secret = f"\t{ant_key}"
    for validator_call in (
        lambda: validate_slug(raw_secret, "node_id"),
        lambda: parse_http_url(f"not-a-url-{ant_key}", "api_url"),
        lambda: parse_http_url(f"https://example.com/{ant_key} trailing", "api_url"),
        lambda: parse_http_url(f"https://user:{ant_key}@192.168.2.4/", "api_url"),
        lambda: parse_http_url(f"https://[bad:{ant_key}]/", "api_url"),
        lambda: parse_http_url(f"https://192.168.2.4:abc{ant_key}/", "api_url"),
        lambda: validate_hostname(f"bad host {ant_key}", "hostname"),
        lambda: validate_linux_user(f"1{ant_key}"),
        lambda: validate_ip(raw_secret),
        lambda: validate_cidr(raw_secret),
    ):
        with pytest.raises(ValueError) as exc:
            validator_call()
        assert "Zq9Xw8Vu7Ts6" not in str(exc.value)

    for bad_repo in (
        f"https://github.com/org/repo?token={ant_key}",
        "https://github.com/",
    ):
        with pytest.raises(ValidationError) as repo_exc:
            BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA, dotfiles_repo_url=bad_repo)
        assert "Zq9Xw8Vu7Ts6" not in format_validation_error(repo_exc.value)

    with pytest.raises(ValidationError) as pub_exc:
        BundleRequest(ssh_authorized_keys=[ant_key], arcus_sha256=DUMMY_SHA)
    formatted = format_validation_error(pub_exc.value)
    assert "Zq9Xw8Vu7Ts6" not in formatted
    assert "invalid OpenSSH public key format" in formatted


def test_secret_ingress_egress_parity_own_tokens_and_localized_keywords() -> None:
    """Every secret redacted by egress scrubbing must also be rejected on ingress, including fleet tokens."""
    from homelab_fleet.domain.secrets import find_secret_violation, scrub_secrets_in_text

    samples = (
        "\\tghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "\\nsk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe",
        "ghp_\\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "\\x09sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe",
        "apr_" + "A" * 32,
        "enr_tok_" + "B" * 32,
        "passwort=GeheimXyz123",
        "mdp=SecretQuebec123",
        "contrasena=ClaveSecreta123",
        "PuTTY-User-Key-File-3: ssh-ed25519",
        "Private-Lines: 2",
    )
    for sample in samples:
        scrubbed = scrub_secrets_in_text(sample)
        assert scrubbed != sample and "[REDACTED]" in scrubbed, f"egress missed {sample!r}"
        assert find_secret_violation(sample) is not None, f"ingress/egress mismatch on {sample!r}"

    # Enrollment token values are permitted strictly when allow_enrollment_token_value=True (enrollment.json only)
    enr_tok = "enr_tok_" + "B" * 32
    assert (
        find_secret_violation(
            f'{{"one_time_token": "{enr_tok}"}}',
            allow_keys=frozenset({"one_time_token"}),
            allow_enrollment_token_value=True,
        )
        is None
    )
    assert (
        find_secret_violation(f'{{"one_time_token": "{enr_tok}"}}', allow_keys=frozenset({"one_time_token"}))
        == "fleet-enrollment-token"
    )
    assert find_secret_violation(enr_tok) == "fleet-enrollment-token"


def test_secret_scanner_covers_html_entities_localized_keywords_chpasswd_and_query_params() -> None:
    """HTML entities, localized keywords, chpasswd here-strings, ?key=/?sig=, and prose secrets are blocked."""
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, scrub_secrets_in_text

    secret_samples = (
        "password&#61;Hunter2Secret",
        "password&#x3d;Hunter2Secret",
        "password&equals;Hunter2Secret",
        "password&colon;Hunter2Secret",
        "the password is Hunter2Secret",
        "chpasswd <<< 'root:Hunter2Secret'",
        "https://api.example/v1?key=Hunter2Secret",
        "https://api.example/v1?foo=1&sig=Hunter2Secret",
        "senha=Segredo123",
        "\u043f\u0430\u0440\u043e\u043b\u044c=Secret123",
        "wachtwoord=Geheim123",
        "parola=Segreto123",
        "has\u0142o=Tajne123",
        "l\u00f6senord=Hemligt123",
        "\u30d1\u30b9\u30ef\u30fc\u30c9: Secret123",
        "\u5bc6\u7801=Secret123",
        "salasana=Salainen123",
    )
    for sample in secret_samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert scrubbed != sample and "[REDACTED]" in scrubbed, f"egress missed {sample!r}"

    for key in (
        "\u043f\u0430\u0440\u043e\u043b\u044c",
        "\u30d1\u30b9\u30ef\u30fc\u30c9",
        "\u5bc6\u7801",
        "has\u0142o",
        "l\u00f6senord",
        "senha",
        "wachtwoord",
        "salasana",
    ):
        with pytest.raises(ValueError, match="inline secret"):
            assert_no_inline_secrets({key: "plain-value"}, "cfg")

    # Benign English error/doc sentences must NOT trigger false positives on ingress or egress scrubbing
    for benign in (
        "password is required for SSH fallback",
        "approval token is expired",
        "secret is stored in Bitwarden",
        "passphrase is optional",
    ):
        assert find_secret_violation(benign) is None, f"false positive on {benign!r}"
        assert scrub_secrets_in_text(benign) == benign, f"egress corrupted benign text {benign!r}"


def test_secret_scanner_blocks_multiword_keys_percent_octal_double_entities_cli_flags_and_yaml_blocks() -> None:
    """Multi-word spaced keys, %XX/octal/nested HTML encodings, CLI --password flags, and YAML blocks are caught."""
    from homelab_fleet.domain.secrets import find_secret_violation, scrub_secrets_in_text

    samples = (
        ("api key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("API Key = Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("auth key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("pre-shared key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("secret key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("access key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("parola d'ordine: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("authelia_session=Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("%70assword=Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("pwd%3DHunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password\\075Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password&amp;#61;Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("tool --password Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password: |\n  Hunter2S3cretXyz", "Hunter2S3cretXyz"),
    )
    for sample, secret_value in samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert secret_value not in scrubbed and "[REDACTED]" in scrubbed, f"egress leaked {sample!r} -> {scrubbed!r}"


def test_secret_scanner_blocks_auth_headers_fat_arrows_ruby_double_percent_and_postcondition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Authorization headers, => assignments, Ruby symbols, %2570, CLI flags, and scrub postcondition hold."""
    import homelab_fleet.domain.secrets as secrets_mod
    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        scrub_identifier,
        scrub_secrets_in_text,
    )

    samples = (
        ("Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b", "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"),
        (
            'curl -H "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"',
            "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
        ),
        ("Proxy-Authorization: Token Hunter2ProxySecret", "Hunter2ProxySecret"),
        ("Authorization=Digest Hunter2DigestSecret", "Hunter2DigestSecret"),
        ("'password' => 'Hunter2Leaked'", "Hunter2Leaked"),
        ("password => Hunter2Leaked", "Hunter2Leaked"),
        ('{:password => "Hunter2RubySecret"}', "Hunter2RubySecret"),
        ("Bearer abc123", "abc123"),
        ("SSHPASS=Hunter2Sshpass", "Hunter2Sshpass"),
        ("cmd --auth-token Hunter2Tok --client-secret Hunter2Cs", "Hunter2Tok"),
        ("cmd --pass Hunter2Short --pw Hunter2Pw", "Hunter2Short"),
        ("%2570assword=Hunter2DoublePct", "Hunter2DoublePct"),
        ("https://s3.local/obj?X-Amz-Signature=Hunter2Sig", "Hunter2Sig"),
    )
    for sample, secret_val in samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert secret_val not in scrubbed, f"egress leaked {secret_val!r} in {scrubbed!r}"
        assert find_secret_violation(scrubbed) is None, f"postcondition violated for {sample!r} -> {scrubbed!r}"

    with pytest.raises(ValueError, match="inline secret"):
        assert_no_inline_secrets({"access_key": "plain-value"}, "cfg")

    assert scrub_identifier("'password' => 'Hunter2Leaked'") == "'[REDACTED]'"
    assert scrub_identifier("safe-node-id") == "'safe-node-id'"

    # Postcondition fallback scrubs only offending lines (and collapses whole text if multi-line match remains)
    with monkeypatch.context() as mp:
        mp.setattr(secrets_mod, "_scrub_single_form", lambda s: s)
        mp.setattr(secrets_mod, "_scrub_shadow_spans", lambda s: s)
        assert scrub_secrets_in_text("safe line\npassword=Hunter2Fallback\n") == "safe line\n[REDACTED]\n"
        assert scrub_secrets_in_text("password:\n  Hunter2Multiline") == "[REDACTED]"


def test_secret_scanner_handles_large_benign_inputs_and_attached_cli_or_netrc_patterns() -> None:
    """Keep long benign strings intact and catch secrets in attached CLI flags and .netrc entries."""
    from time import process_time

    from homelab_fleet.domain.secrets import find_secret_violation, scrub_loc_segment, scrub_secrets_in_text

    benign_payloads = (
        "echo :x " * 2000,
        "echo :x | " * 1600,
        "ipmitool " * 1800,
        "curl -u " * 2000,
        "&amp;" * 3200,
        "a" * 16000,
    )
    for payload in benign_payloads:
        started = process_time()
        assert find_secret_violation(payload) is None
        assert scrub_secrets_in_text(payload) == payload
        # Catch severe regex backtracking independently of runner scheduling.
        assert process_time() - started < 2.0

    # 2. Attached short-option CLI flags, numbered/suffixed keys, and .netrc / prose login-password forms
    samples = (
        ("curl -uadmin:Hunter2curl https://192.168.2.4/api", "Hunter2curl"),
        ("smbclient //nas/share -Uadmin%Hunter2smb", "Hunter2smb"),
        ("docker login -pHunter2docker -u operator registry.home.arpa", "Hunter2docker"),
        ("sshpass -pHunter2ssh ssh root@192.168.2.4", "Hunter2ssh"),
        ("redis-cli -aHunter2redis ping", "Hunter2redis"),
        ("snmpwalk -v2c -cHunter2snmp 192.168.2.20", "Hunter2snmp"),
        ("admin_password1=Tr0ub4dor3x", "Tr0ub4dor3x"),
        ("root_password_new: Tr0ub4dor3y", "Tr0ub4dor3y"),
        ("machine nas login admin password Hunter2netrc", "Hunter2netrc"),
        ("login admin password Hunter2login", "Hunter2login"),
    )
    for sample, marker in samples:
        assert find_secret_violation(sample) is not None, f"missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert marker not in scrubbed
        assert find_secret_violation(scrubbed) is None

    # Safe flags / metadata suffixes do not false-positive
    for benign in (
        "docker login --registry-path /tmp",
        "curl --user-agent homelab-fleet https://192.168.2.2",
        "auth_required=true",
        "password_policy=strict",
        "machine nas login admin password required",
    ):
        assert find_secret_violation(benign) is None, f"false positive on {benign!r}"

    # Oversized error loc segments short-circuit without echoing attacker text
    assert scrub_loc_segment(0) == 0
    assert scrub_loc_segment("echo :x " * 100) == "[OVERSIZED_KEY]"
    assert scrub_loc_segment("password=Hunter2short") == "password=[REDACTED]"


def test_secret_scrubbing_redacts_full_multiword_quoted_htpasswd_and_expanded_detectors() -> None:
    """Multi-word, quoted, YAML-block, htpasswd, and expanded CLI/token secrets leave zero plaintext fragments."""
    from time import process_time

    from homelab_fleet.domain.secrets import (
        find_secret_violation,
        scrub_identifier,
        scrub_secrets_in_text,
        scrub_untrusted_name,
    )

    # Every token in `forbidden_tokens` must vanish completely from scrubbed output!
    full_redaction_cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("password: Hunter 2 Secret", ("Hunter", "Secret")),
        ('{"password":"Hunter 2 Secret"}', ("Hunter", "Secret")),
        ("password: 'correct horse battery staple'", ("correct", "horse", "battery", "staple")),
        ("sshpass -p 'Hunter2 Secret' ssh root@192.168.2.4", ("Hunter2", "Secret")),
        ("ipmitool -H 192.168.2.5 -U ADMIN -P 'Bmc Pass 99' chassis status", ("Bmc", "Pass", "99")),
        ("mysql -u root -p'Db Pass Word' fleet", ("Db", "Pass", "Word")),
        ("curl -u 'admin:Curl Pass 99' https://192.168.2.4/api", ("Curl", "Pass", "99")),
        ("smbclient //192.168.2.4/tank -U 'operator%Smb Pass 88'", ("Smb", "Pass", "88")),
        ("redis-cli --pass 'Redis Pass 77' ping", ("Redis", "Pass", "77")),
        ("docker login -p 'Docker Pass 66' registry.home.arpa", ("Docker", "Pass", "66")),
        ("snmpwalk -v2c -c 'Snmp Comm 55' 192.168.2.20", ("Snmp", "Comm", "55")),
        ("pihole -a -p 'Pihole Pass 44'", ("Pihole", "Pass", "44")),
        ("htpasswd -b /etc/caddy/htpasswd admin Hunter2Secret", ("Hunter2Secret",)),
        ("htpasswd -nb admin 'Multi Word Htpass'", ("Multi", "Word", "Htpass")),
        ("password: |\n  FirstLineSecret\n  SecondLineSecret", ("FirstLineSecret", "SecondLineSecret")),
        ("BW_SESSION=bwSessValue1234567890", ("bwSessValue1234567890",)),
        ("OP_SESSION_myteam=opSessValue1234567890", ("opSessValue1234567890",)),
        ("fleetctl --admin-password 'Admin Pass 11' sync", ("Admin", "Pass", "11")),
        ("fleetctl --root-pass RootPass22 sync", ("RootPass22",)),
        ("ldapsearch -D cn=admin -w 'Ldap Pass 33'", ("Ldap", "Pass", "33")),
        ("mosquitto_pub -h 192.168.2.2 -P 'Mqtt Pass 44' -t test", ("Mqtt", "Pass", "44")),
        ("openssl enc -aes-256-cbc -k 'Ssl Pass 55' -in a", ("Ssl", "Pass", "55")),
        ("wpa_passphrase HomeWifi 'Wifi Pass 66'", ("Wifi", "Pass", "66")),
        ("username admin privilege 15 password 0 CiscoPass77", ("CiscoPass77",)),
        ("key-string 7 KeyStringPass88", ("KeyStringPass88",)),
        ("The password is: Prose Secret 99", ("Prose", "Secret", "99")),
        ("PASSWORD UpperEnvPass00", ("UpperEnvPass00",)),
        ("machine nas login admin password 'Netrc Secret 12'", ("Netrc", "Secret", "12")),
        ("npm_AbCdEf0123456789AbCdEf0123456789", ("npm_AbCdEf",)),
        ("pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTBhYmNkZWZnaGlqa2w", ("pypi-AgE",)),
        ("SG.AbCdEf0123456789AbCdEf.0123456789AbCdEf0123456789", ("SG.AbCdEf",)),
        ("dop_v1_" + "a" * 64, ("dop_v1_",)),
    )
    for sample, forbidden in full_redaction_cases:
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert find_secret_violation(scrubbed) is None, f"residual secret in {scrubbed!r}"
        for token in forbidden:
            assert token not in scrubbed, f"fragment {token!r} leaked in {scrubbed!r} (from {sample!r})"

    # Benign prose and flags must remain false-positive free
    for benign in (
        "The password is required for high-risk actions.",
        "Password is not set on immutable appliances.",
        "caddy --bypass vault.home.arpa",
        "All systems healthy",
    ):
        assert find_secret_violation(benign) is None, f"false positive on {benign!r}"

    # Untrusted identifier/name helpers redact completely and bound length
    assert scrub_untrusted_name("password: correct horse battery staple") == "[REDACTED]"
    assert scrub_untrusted_name("htpasswd -b /etc/h admin Hunter2Secret") == "[REDACTED]"
    assert scrub_untrusted_name("x" * 500) == "[OVERSIZED_IDENTIFIER]"
    assert scrub_identifier("x" * 500) == "'[OVERSIZED_IDENTIFIER]'"

    # Every marker in a large, single-line input must be redacted.
    big_pem = ("-----BEGIN " + "PRIVATE KEY----- ") * 35000
    started = process_time()
    assert find_secret_violation(big_pem) == "private-key"
    assert scrub_secrets_in_text(big_pem) == "[REDACTED] " * 35000
    assert process_time() - started < 5.0
