"""Unattended USB provisioning bundle compiler with zero-secret safety verification."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.domain.profiles import ResolvedProfile
from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation
from homelab_fleet.domain.topology import (
    FleetNode,
    LinuxHostConfig,
    TrueNasBladeConfig,
    parse_http_url,
    validate_hostname,
    validate_ip,
    validate_linux_user,
    validate_no_control_chars,
    validate_slug,
)

_SSH_PUBKEY_RE = re.compile(
    r"^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) "
    r"[A-Za-z0-9+/=]{16,}(?: [^\r\n\x00-\x1f\x7f]+)?$"
)
_SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$")
_DEBIAN_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_SAFE_URL_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._/@~+-]*)?$")
_REQUIRED_BOOTSTRAP_PACKAGES: tuple[str, ...] = ("ca-certificates", "curl", "git", "openssl", "wireguard-tools")


class BundleSecurityError(ValueError):
    """Raised when a provisioning bundle would leak long-lived secret material."""


def _validate_url_host_and_port(url: str, *, label: str, allowed_schemes: frozenset[str], require_path: bool) -> str:
    _scheme, _host, _port, path, query, fragment = parse_http_url(url, label, allowed_schemes=allowed_schemes)
    if query or fragment:
        raise ValueError(f"invalid {label}: query strings and fragments are not permitted")
    if require_path and (not path or path == "/"):
        raise ValueError(f"invalid {label}: repository path is required")
    if not _SAFE_URL_PATH_RE.fullmatch(path):
        raise ValueError(f"invalid {label}: path contains disallowed characters")
    return url


def validate_hub_url(value: str) -> str:
    """Validate and canonicalize an HTTPS hub URL (or loopback HTTP for local development/testing)."""
    trimmed = value.strip().rstrip("/")
    scheme, host, port, path, _query, _fragment = parse_http_url(
        trimmed, label="hub_url", allowed_schemes=frozenset({"http", "https"})
    )
    _validate_url_host_and_port(
        trimmed, label="hub_url", allowed_schemes=frozenset({"http", "https"}), require_path=False
    )
    if scheme == "http" and host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("hub_url must use https:// (or loopback http:// for local testing)")
    host_fmt = f"[{host}]" if ":" in host else host
    port_part = f":{port}" if port is not None else ""
    return f"{scheme}://{host_fmt}{port_part}{path}"


def _validate_debian_packages(packages: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for pkg in packages:
        validate_no_control_chars(pkg, "packages")
        if not _DEBIAN_PACKAGE_RE.fullmatch(pkg):
            raise ValueError("invalid Debian package name (must match ^[a-z0-9][a-z0-9+.-]{0,127}$)")
        if pkg not in seen:
            seen.add(pkg)
            cleaned.append(pkg)
    for required in _REQUIRED_BOOTSTRAP_PACKAGES:
        if required not in seen:
            seen.add(required)
            cleaned.append(required)
    return cleaned


class EnrollmentTicket(BaseModel):
    """Short-lived, single-use, node-bound bootstrap credential placed on USB media."""

    model_config = ConfigDict(extra="forbid")

    token_id: str = Field(min_length=8)
    node_id: str = Field(min_length=1)
    hub_url: str = Field(min_length=1)
    hub_cert_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expires_at: float
    one_time_token: str = Field(min_length=16)

    @field_validator("hub_url")
    @classmethod
    def _check_hub_url(cls, value: str) -> str:
        return validate_hub_url(value)


class ProvisioningBundle(BaseModel):
    """Deterministic file tree ready to write onto a FAT32 CIDATA or post-install USB."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    target_os: Literal["ubuntu", "debian", "truenas_scale"]
    profile_id: str
    enrollment_token_id: str
    files: dict[str, str]
    sha256sums: dict[str, str]


class BundleRequest(BaseModel):
    """Input parameters for compiling a USB provisioning bundle."""

    model_config = ConfigDict(extra="forbid")

    gateway_ip: str = "192.168.2.1"
    dns_ip: str = "192.168.2.3"
    prefix_length: int = Field(default=24, ge=8, le=30)
    ssh_authorized_keys: list[str] = Field(min_length=1)
    arcus_version: str = Field(default="v0.21.0")
    arcus_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    dotfiles_repo_url: str = "https://github.com/poipoi300/dotfiles.git"

    @property
    def arcus_release_url(self) -> str:
        return f"https://github.com/grunclepug/arcus/releases/download/{self.arcus_version}/arcus"

    @field_validator("gateway_ip", "dns_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("arcus_version")
    @classmethod
    def _check_version(cls, value: str) -> str:
        if not _SEMVER_TAG_RE.fullmatch(value):
            raise ValueError("arcus_version must be a pinned semver tag like 'v0.21.0' (never 'latest')")
        return value

    @field_validator("dotfiles_repo_url")
    @classmethod
    def _check_repo_url(cls, value: str) -> str:
        return _validate_url_host_and_port(
            value,
            label="dotfiles_repo_url",
            allowed_schemes=frozenset({"https"}),
            require_path=True,
        )

    @field_validator("ssh_authorized_keys")
    @classmethod
    def _check_pubkeys(cls, keys: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw_key in keys:
            if "\n" in raw_key or "\r" in raw_key or "\x00" in raw_key:
                raise ValueError("ssh_authorized_keys entries must be single-line public keys without newlines")
            text = raw_key.strip()
            if "PRIVATE KEY" in text:
                raise ValueError("ssh_authorized_keys must contain public keys only, never private keys")
            if not _SSH_PUBKEY_RE.fullmatch(text):
                raise ValueError("invalid OpenSSH public key format")
            assert_no_inline_secrets(text, "ssh_authorized_keys")
            cleaned.append(text)
        return cleaned


def scan_bundle_for_secrets(files: dict[str, str]) -> None:
    """Abort if any generated file contains private keys, passwords, or long-lived secret material."""
    for path, content in sorted(files.items()):
        allowed = (
            frozenset({"one_time_token"})
            if path in {"enrollment.json", "bootstrap/install.sh", "bootstrap/register-blade.sh"}
            else frozenset()
        )
        hit = find_secret_violation(
            content,
            allow_keys=allowed,
            allow_enrollment_token_value=(path == "enrollment.json"),
        )
        if hit is not None:
            raise BundleSecurityError(f"refusing to emit USB bundle: {path!r} matched secret rule {hit!r}")
        if path.endswith(".json"):
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                continue
            try:
                assert_no_inline_secrets(parsed, path, allow_keys=allowed)
            except ValueError as error:
                raise BundleSecurityError(f"refusing to emit USB bundle: {error}") from error


def _sha256_manifest(files: dict[str, str]) -> dict[str, str]:
    return {path: hashlib.sha256(content.encode("utf-8")).hexdigest() for path, content in sorted(files.items())}


def _has_explicit_override_or_mixin(resolved: ResolvedProfile, key: str) -> bool:
    return any(
        entry.path.split(".", 1)[0].split("[", 1)[0] == key and entry.layer_kind in {"mixin", "override"}
        for entry in resolved.provenance
    )


def _resolved_str(resolved: ResolvedProfile, key: str, fallback: str) -> str:
    raw = resolved.values.get(key)
    return raw if isinstance(raw, str) and raw.strip() else fallback


def _typed_or_override_str(resolved: ResolvedProfile, key: str, typed_value: str) -> str:
    """Use explicit mixin/override values when present; otherwise honor authoritative typed `node.config`."""
    if _has_explicit_override_or_mixin(resolved, key):
        return _resolved_str(resolved, key, typed_value)
    return typed_value or _resolved_str(resolved, key, typed_value)


def _typed_or_override_str_list(resolved: ResolvedProfile, key: str, typed_value: list[str]) -> list[str]:
    """Use explicit mixin/override list values when present; otherwise honor authoritative typed `node.config`."""
    if _has_explicit_override_or_mixin(resolved, key):
        return _resolved_str_list(resolved, key, typed_value)
    return list(typed_value) if typed_value else _resolved_str_list(resolved, key, typed_value)


def _resolved_str_list(resolved: ResolvedProfile, key: str, fallback: list[str]) -> list[str]:
    raw = resolved.values.get(key)
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return [str(item) for item in raw]
    return list(fallback)


def _dump_yaml(document: object, *, sort_keys: bool = True) -> str:
    return yaml.safe_dump(document, sort_keys=sort_keys, default_flow_style=False, allow_unicode=False)


def _parse_tls_target(hub_url: str) -> tuple[bool, str, str]:
    scheme, host, port, _path, _query, _fragment = parse_http_url(hub_url, "hub_url")
    is_https = scheme == "https"
    effective_port = port or (443 if is_https else 80)
    connect_host = f"[{host}]" if ":" in host else host
    return is_https, host, f"{connect_host}:{effective_port}"


# Debian/Ubuntu package scraped by fleet-managed Prometheus when `linux_host.node_exporter` is enabled.
NODE_EXPORTER_APT_PACKAGE = "prometheus-node-exporter"

_SAFE_BUNDLE_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "hostname",
        "os_family",
        "management_ip",
        "ssh_user",
        "ssh_port",
        "arcus_profile",
        "keep_lightweight",
        "packages",
        "timezone",
        "zfs_pools",
        "custom_hostname",
        "hardware",
        "api_url",
        "bmc_node_id",
        "vlans",
        "port_count",
        "gpu_passthrough",
        "slog_device",
        "vault_sync",
    }
)
_SAFE_TRUENAS_BUNDLE_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "hostname",
        "management_ip",
        "timezone",
        "zfs_pools",
        "custom_hostname",
        "hardware",
        "api_url",
        "bmc_node_id",
        "slog_device",
    }
)
_ZFS_POOL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){0,2}$")
_DEV_PATH_RE = re.compile(r"^/dev/[A-Za-z0-9/_.-]{1,64}$")
_HW_NIC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_HW_PROV_PATH_RE = re.compile(
    r"^hardware(?:\.(?:fan_policy|nics(?:\[[A-Za-z0-9][A-Za-z0-9._-]{0,31}\](?:\.(?:id|speed_mbps))?)?))?$"
)
_VAULT_SYNC_PROV_PATH_RE = re.compile(
    r"^vault_sync(?:\.(?:server_url|bindings(?:\[[a-z0-9][a-z0-9._-]{0,63}\]"
    r"(?:\.(?:id|item|attribute|target|env_var|path|host|optional))?)?))?$"
)
_VAULT_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_VAULT_ITEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@ -]{0,127}$")
_VAULT_CUSTOM_FIELD_RE = re.compile(r"^field:[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
_VAULT_REL_PATH_RE = re.compile(r"^\.(?:config|local)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_VAULT_FQDN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_VAULT_FORBIDDEN_SUBDIRS: frozenset[str] = frozenset({"arcus", ".git"})
_FAN_POLICIES: frozenset[str] = frozenset({"quiet", "balanced", "performance"})
_OS_FAMILIES: frozenset[str] = frozenset({"arch", "ubuntu", "debian", "raspbian"})


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_zfs_pools(pools: list[str]) -> list[str]:
    cleaned: list[str] = []
    for pool in pools:
        validate_no_control_chars(pool, "zfs_pools")
        if not _ZFS_POOL_RE.fullmatch(pool):
            raise ValueError("invalid ZFS pool name (must match ^[A-Za-z][A-Za-z0-9._-]{0,63}$)")
        cleaned.append(pool)
    return cleaned


def _sanitize_bundle_hardware(raw: object) -> dict[str, object]:
    """Emit strictly typed hardware fields (`nics` and `fan_policy`) and drop any unknown nested keys."""
    if not isinstance(raw, dict):
        return {}
    safe: dict[str, object] = {}
    fan_policy = raw.get("fan_policy")
    if isinstance(fan_policy, str) and fan_policy in _FAN_POLICIES:
        safe["fan_policy"] = fan_policy
    raw_nics = raw.get("nics")
    if isinstance(raw_nics, list):
        safe_nics: list[dict[str, object]] = []
        for entry in raw_nics:
            if not isinstance(entry, dict):
                continue
            nic_id = entry.get("id")
            if not isinstance(nic_id, str) or not _HW_NIC_ID_RE.fullmatch(nic_id):
                continue
            nic_doc: dict[str, object] = {"id": nic_id}
            speed = entry.get("speed_mbps")
            if _is_plain_int(speed) and isinstance(speed, int) and 1 <= speed <= 400000:
                nic_doc["speed_mbps"] = speed
            safe_nics.append(nic_doc)
        safe["nics"] = safe_nics
    return safe


def _validate_vault_dns_host(host: str) -> str | None:
    """Validate a multi-label DNS FQDN (matching `fleet-secrets-sync`: rejects IPs, `127.1`, and single labels)."""
    clean = host.strip().lower().rstrip(".")
    if not clean or not _VAULT_FQDN_RE.fullmatch(clean):
        return None
    return clean


def _validate_vault_server_url(url: str) -> str | None:
    """Validate an HTTPS DNS Vaultwarden URL (rejecting raw IP literals, credentials, queries, and fragments)."""
    trimmed = url.strip().rstrip("/")
    try:
        _scheme, host, port, path, query, fragment = parse_http_url(
            trimmed, "vault_sync.server_url", allowed_schemes=frozenset({"https"})
        )
    except ValueError:
        return None
    if query or fragment or not _SAFE_URL_PATH_RE.fullmatch(path):
        return None
    clean_host = _validate_vault_dns_host(host)
    if clean_host is None:
        return None
    port_part = f":{port}" if port is not None else ""
    return f"https://{clean_host}{port_part}{path}"


def _sanitize_vault_binding(entry: object) -> dict[str, object] | None:
    if not isinstance(entry, dict):
        return None
    raw_id = entry.get("id")
    raw_item = entry.get("item")
    raw_attr = entry.get("attribute", "password")
    raw_target = entry.get("target")
    if not isinstance(raw_id, str) or not isinstance(raw_item, str) or not isinstance(raw_attr, str):
        return None
    try:
        clean_id = validate_slug(raw_id, "vault_sync.binding.id")
    except ValueError:
        return None
    item = raw_item.strip()
    if not _VAULT_ITEM_RE.fullmatch(item) or find_secret_violation(item) is not None:
        return None
    if raw_attr not in {"password", "username", "notes"} and not _VAULT_CUSTOM_FIELD_RE.fullmatch(raw_attr):
        return None

    clean: dict[str, object] = {"id": clean_id, "item": item, "attribute": raw_attr}
    if raw_target == "env":
        env_var = entry.get("env_var")
        if not isinstance(env_var, str) or not _VAULT_ENV_VAR_RE.fullmatch(env_var):
            return None
        clean["target"] = "env"
        clean["env_var"] = env_var
    elif raw_target == "file":
        rel_path = entry.get("path")
        if not isinstance(rel_path, str) or ".." in rel_path or not _VAULT_REL_PATH_RE.fullmatch(rel_path):
            return None
        top_subdir = rel_path.split("/", 2)[1]
        if top_subdir in _VAULT_FORBIDDEN_SUBDIRS:
            return None
        clean["target"] = "file"
        clean["path"] = rel_path
    elif raw_target == "gh":
        clean["target"] = "gh"
        raw_host = entry.get("host")
        if raw_host is not None:
            if not isinstance(raw_host, str):
                return None
            clean_host = _validate_vault_dns_host(raw_host)
            if clean_host is None:
                return None
            clean["host"] = clean_host
    else:
        return None

    optional = entry.get("optional")
    if isinstance(optional, bool):
        clean["optional"] = optional
    return clean


def _sanitize_bundle_vault_sync(raw: object) -> dict[str, object] | None:
    """Validate and narrow a profile's Vaultwarden DNS static-secret sync manifest."""
    if not isinstance(raw, dict):
        return None
    raw_url = raw.get("server_url")
    if not isinstance(raw_url, str):
        return None
    clean_url = _validate_vault_server_url(raw_url)
    if clean_url is None:
        return None
    raw_bindings = raw.get("bindings", [])
    if not isinstance(raw_bindings, list):
        return None
    safe_bindings: list[dict[str, object]] = []
    for entry in raw_bindings:
        clean_binding = _sanitize_vault_binding(entry)
        if clean_binding is not None:
            safe_bindings.append(clean_binding)
    return {"server_url": clean_url, "bindings": safe_bindings}


def _sanitize_bundle_profile_value(key: str, val: object) -> tuple[bool, object]:
    """Validate and narrow one allowlisted profile value before writing it into USB media."""
    try:
        if key == "hostname" and isinstance(val, str):
            return True, validate_hostname(val)
        if key == "os_family" and isinstance(val, str) and val in _OS_FAMILIES:
            return True, val
        if key == "management_ip" and isinstance(val, str):
            return True, validate_ip(val)
        if key == "ssh_user" and isinstance(val, str):
            return True, validate_linux_user(val)
        if key == "ssh_port" and _is_plain_int(val) and isinstance(val, int) and 1 <= val <= 65535:
            return True, val
        if key == "arcus_profile" and isinstance(val, str):
            return True, validate_slug(val, "arcus_profile")
        if key in {"keep_lightweight", "custom_hostname", "gpu_passthrough"} and isinstance(val, bool):
            return True, val
        if key == "packages" and isinstance(val, list) and all(isinstance(p, str) for p in val):
            return True, [p for p in val if _DEBIAN_PACKAGE_RE.fullmatch(p)]
        if key == "timezone" and isinstance(val, str) and _TIMEZONE_RE.fullmatch(val):
            return True, val
        if key == "zfs_pools" and isinstance(val, list) and all(isinstance(p, str) for p in val):
            return True, [p for p in val if _ZFS_POOL_RE.fullmatch(p)]
        if key == "hardware" and isinstance(val, dict):
            return True, _sanitize_bundle_hardware(val)
        if key == "api_url" and isinstance(val, str):
            _scheme, _host, _port, _path, query, fragment = parse_http_url(val, "api_url")
            if not query and not fragment:
                return True, val
            return False, None
        if key == "bmc_node_id":
            if val is None:
                return True, None
            if isinstance(val, str):
                return True, validate_slug(val, "bmc_node_id")
            return False, None
        if key == "vlans" and isinstance(val, list):
            clean_vlans = [v for v in val if _is_plain_int(v) and isinstance(v, int) and 1 <= v <= 4094]
            if len(clean_vlans) == len(val):
                return True, clean_vlans
            return False, None
        if key == "port_count" and _is_plain_int(val) and isinstance(val, int) and 1 <= val <= 96:
            return True, val
        if key == "slog_device" and isinstance(val, str) and _DEV_PATH_RE.fullmatch(val) and ".." not in val:
            return True, val
        if key == "vault_sync" and isinstance(val, dict):
            clean_vault = _sanitize_bundle_vault_sync(val)
            if clean_vault is not None:
                return True, clean_vault
            return False, None
    except ValueError:
        return False, None
    return False, None


def _is_allowed_provenance_path(path: str, safe_values: dict[str, object]) -> bool:
    top_key = path.split(".", 1)[0].split("[", 1)[0]
    if top_key not in safe_values:
        return False
    if top_key == "hardware":
        return _HW_PROV_PATH_RE.fullmatch(path) is not None
    if top_key == "vault_sync":
        return _VAULT_SYNC_PROV_PATH_RE.fullmatch(path) is not None
    return True


def allowlisted_resolved_profile(resolved: ResolvedProfile) -> ResolvedProfile:
    """Return a ResolvedProfile restricted strictly to validated provisioning/hardware allowlisted fields."""
    safe = _allowlisted_resolved_dump(resolved)
    return ResolvedProfile.model_validate(safe)


def _allowlisted_resolved_dump(
    resolved: ResolvedProfile,
    effective_values: dict[str, object] | None = None,
) -> dict[str, object]:
    """Emit only strictly validated provisioning/hardware profile fields into USB `profile.resolved.json`."""
    allowed_keys = (
        _SAFE_TRUENAS_BUNDLE_PROFILE_KEYS if resolved.node_kind == "truenas_blade" else _SAFE_BUNDLE_PROFILE_KEYS
    )
    safe_values: dict[str, object] = {}
    for key, val in resolved.values.items():
        if key not in allowed_keys:
            continue
        ok, sanitized = _sanitize_bundle_profile_value(key, val)
        if ok:
            safe_values[key] = sanitized
    synced_keys: set[str] = set()
    if effective_values:
        for key, eff_val in effective_values.items():
            if key not in allowed_keys:
                continue
            ok, sanitized = _sanitize_bundle_profile_value(key, eff_val)
            if ok and safe_values.get(key) != sanitized:
                safe_values[key] = sanitized
                synced_keys.add(key)
    previous_sources = {entry.path: entry.source_id for entry in resolved.provenance if entry.path in synced_keys}
    safe_provenance = [
        entry.model_dump(mode="json")
        for entry in resolved.provenance
        if _is_allowed_provenance_path(entry.path, safe_values)
        and entry.path.split(".", 1)[0].split("[", 1)[0] not in synced_keys
    ]
    safe_provenance.extend(
        {
            "path": key,
            "source_id": "node.config",
            "layer_kind": "override",
            "overridden_from": previous_sources.get(key),
        }
        for key in sorted(synced_keys)
    )
    return {
        "profile_id": resolved.profile_id,
        "node_kind": resolved.node_kind,
        "chain": list(resolved.chain),
        "applied_mixins": list(resolved.applied_mixins),
        "values": safe_values,
        "provenance": safe_provenance,
    }


def _tls_pin_snippet(hub_url: str, cert_sha256: str) -> str:
    is_https, host, connect_target = _parse_tls_target(hub_url)
    if not is_https:
        return "CURL_TLS_ARGS=()\n# Loopback HTTP test hub URL; TLS certificate pinning skipped.\n"
    is_ip_literal = False
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False
    verify_host_flag = "-verify_ip" if is_ip_literal else "-verify_hostname"
    return (
        f"HUB_TLS_HOST={shlex.quote(host)}\n"
        f"HUB_TLS_CONNECT={shlex.quote(connect_target)}\n"
        f"HUB_CERT_SHA256={shlex.quote(cert_sha256)}\n"
        'mkdir -p "$TLS_DIR/empty-capath"\n'
        'openssl s_client -showcerts -connect "$HUB_TLS_CONNECT" -servername "$HUB_TLS_HOST" '
        "</dev/null 2>/dev/null | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' > \"$TLS_DIR/chain.pem\"\n"
        'test -s "$TLS_DIR/chain.pem"\n'
        'awk -v dir="$TLS_DIR" \'/BEGIN CERTIFICATE/{n++} n{print > (dir "/cert-" n ".pem")}\' '
        '"$TLS_DIR/chain.pem"\n'
        'test -s "$TLS_DIR/cert-1.pem"\n'
        'cp "$TLS_DIR/cert-1.pem" "$TLS_DIR/leaf.pem"\n'
        'openssl x509 -in "$TLS_DIR/leaf.pem" -pubkey -noout > "$TLS_DIR/pubkey.pem"\n'
        "PIN_MATCHED=0\n"
        "CURL_TLS_ARGS=()\n"
        "LEAF_SHA=$(openssl x509 -in \"$TLS_DIR/leaf.pem\" -outform DER | openssl dgst -sha256 -r | awk '{print $1}')\n"
        'LEAF_SPKI_SHA=$(openssl pkey -pubin -in "$TLS_DIR/pubkey.pem" -outform DER '
        "| openssl dgst -sha256 -r | awk '{print $1}')\n"
        'if [[ "$LEAF_SHA" == "$HUB_CERT_SHA256" || "$LEAF_SPKI_SHA" == "$HUB_CERT_SHA256" ]]; then\n'
        "  PIN_MATCHED=1\n"
        '  CURL_TLS_ARGS=(--cacert "$TLS_DIR/chain.pem" --capath "$TLS_DIR/empty-capath" '
        '--pinnedpubkey "$TLS_DIR/pubkey.pem")\n'
        "else\n"
        '  for cert_file in "$TLS_DIR"/cert-*.pem; do\n'
        '    [[ "$cert_file" == "$TLS_DIR/cert-1.pem" ]] && continue\n'
        '    CERT_SHA=$(openssl x509 -in "$cert_file" -outform DER '
        "| openssl dgst -sha256 -r | awk '{print $1}')\n"
        '    CERT_SPKI_SHA=$(openssl x509 -in "$cert_file" -pubkey -noout '
        "| openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | awk '{print $1}')\n"
        '    if [[ "$CERT_SHA" == "$HUB_CERT_SHA256" || "$CERT_SPKI_SHA" == "$HUB_CERT_SHA256" ]]; then\n'
        '      cp "$cert_file" "$TLS_DIR/pinned-ca.pem"\n'
        '      : > "$TLS_DIR/untrusted.pem"\n'
        '      for other_file in "$TLS_DIR"/cert-*.pem; do\n'
        '        [[ "$other_file" == "$TLS_DIR/cert-1.pem" || "$other_file" == "$cert_file" ]] && continue\n'
        '        cat "$other_file" >> "$TLS_DIR/untrusted.pem"\n'
        "      done\n"
        '      VERIFY_ARGS=(-partial_chain -trusted "$TLS_DIR/pinned-ca.pem" '
        f'{verify_host_flag} "$HUB_TLS_HOST")\n'
        '      if [[ -s "$TLS_DIR/untrusted.pem" ]]; then\n'
        '        VERIFY_ARGS+=(-untrusted "$TLS_DIR/untrusted.pem")\n'
        "      fi\n"
        '      if openssl verify "${VERIFY_ARGS[@]}" "$TLS_DIR/leaf.pem" >/dev/null 2>&1; then\n'
        "        PIN_MATCHED=1\n"
        '        CURL_TLS_ARGS=(--cacert "$TLS_DIR/pinned-ca.pem" --capath "$TLS_DIR/empty-capath" '
        '--pinnedpubkey "$TLS_DIR/pubkey.pem")\n'
        "        break\n"
        "      fi\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        'if [[ "$PIN_MATCHED" -ne 1 ]]; then\n'
        '  echo "Hub TLS certificate, SPKI, or CA fingerprint mismatch" >&2\n'
        "  exit 1\n"
        "fi\n"
    )


def _cidata_copy_script(target_prefix: str) -> str:
    """POSIX /bin/sh command that locates or mounts CIDATA, copies bootstrap files, and fails loudly if missing."""
    return (
        'set -e; SRC=""; MNT="/run/homelab-cidata"; '
        "for d in /cdrom /cdrom/nocloud /mnt/cidata; do "
        'if [ -f "$d/enrollment.json" ]; then SRC="$d"; break; fi; done; '
        'if [ -z "$SRC" ]; then '
        "DEV=$(blkid -L CIDATA 2>/dev/null || blkid -L cidata 2>/dev/null || true); "
        'if [ -z "$DEV" ] && [ -e /dev/disk/by-label/CIDATA ]; then DEV=/dev/disk/by-label/CIDATA; fi; '
        'if [ -z "$DEV" ] && [ -e /dev/disk/by-label/cidata ]; then DEV=/dev/disk/by-label/cidata; fi; '
        'if [ -n "$DEV" ]; then '
        'REAL_DEV=$(readlink -f "$DEV" 2>/dev/null || printf "%s" "$DEV"); '
        'EXISTING_MNT=$(awk -v d="$REAL_DEV" \'$1 == d {p=$2; gsub(/\\\\040/, " ", p); '
        'gsub(/\\\\011/, "\\t", p); gsub(/\\\\012/, "\\n", p); gsub(/\\\\134/, "\\\\", p); printf "%sX", p; exit}\' '
        "/proc/mounts 2>/dev/null || true); "
        "EXISTING_MNT=${EXISTING_MNT%X}; "
        'if [ -n "$EXISTING_MNT" ] && [ -f "$EXISTING_MNT/enrollment.json" ]; then SRC="$EXISTING_MNT"; '
        'elif mkdir -p "$MNT" && mount -o ro "$DEV" "$MNT" && [ -f "$MNT/enrollment.json" ]; then SRC="$MNT"; fi; '
        "fi; fi; "
        'if [ -z "$SRC" ]; then echo "CIDATA enrollment bundle not found" >&2; exit 1; fi; '
        f"mkdir -p {target_prefix}/etc/homelab-fleet {target_prefix}/usr/local/sbin "
        f"{target_prefix}/etc/systemd/system; "
        f'cp "$SRC/enrollment.json" {target_prefix}/etc/homelab-fleet/enrollment.json; '
        f"chmod 0600 {target_prefix}/etc/homelab-fleet/enrollment.json; "
        f'cp "$SRC/bootstrap/install.sh" {target_prefix}/usr/local/sbin/homelab-fleet-bootstrap.sh; '
        f"chmod 0755 {target_prefix}/usr/local/sbin/homelab-fleet-bootstrap.sh; "
        f'cp "$SRC/bootstrap/homelab-fleet-bootstrap.service" '
        f"{target_prefix}/etc/systemd/system/homelab-fleet-bootstrap.service; "
        f"chmod 0644 {target_prefix}/etc/systemd/system/homelab-fleet-bootstrap.service; "
        'if [ -f "$SRC/bootstrap/vault-sync-manifest.json" ]; then '
        f'cp "$SRC/bootstrap/vault-sync-manifest.json" {target_prefix}/etc/homelab-fleet/vault-sync-manifest.json; '
        f"chmod 0644 {target_prefix}/etc/homelab-fleet/vault-sync-manifest.json; fi; "
        'if [ "$SRC" = "$MNT" ]; then umount "$MNT" || true; rmdir "$MNT" || true; fi'
    )


def build_usb_bundle(
    node: FleetNode,
    resolved: ResolvedProfile,
    request: BundleRequest,
    ticket: EnrollmentTicket,
) -> ProvisioningBundle:
    """Compile a resolved node and enrollment ticket into a verified zero-secret USB bundle."""
    if ticket.node_id != node.id:
        raise ValueError(f"enrollment ticket node {ticket.node_id!r} does not match target node {node.id!r}")
    if resolved.node_kind != node.kind:
        raise ValueError(
            f"resolved profile {resolved.profile_id!r} targets node kind {resolved.node_kind!r}, "
            f"incompatible with node {node.id!r} kind {node.kind!r}"
        )

    enrollment_doc = (
        json.dumps(
            {
                "token_id": ticket.token_id,
                "node_id": ticket.node_id,
                "hub_url": ticket.hub_url,
                "hub_cert_sha256": ticket.hub_cert_sha256,
                "expires_at": ticket.expires_at,
                "one_time_token": ticket.one_time_token,
                "enroll_path": "/api/enroll",
                "note": "Single-use enrollment ticket; burned immediately on first-boot registration.",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    tls_pin_check = _tls_pin_snippet(ticket.hub_url, ticket.hub_cert_sha256)

    files: dict[str, str]
    target_os: Literal["ubuntu", "debian", "truenas_scale"]

    if isinstance(node.config, LinuxHostConfig):
        os_family = _typed_or_override_str(resolved, "os_family", node.config.os_family)
        if os_family not in {"ubuntu", "debian"}:
            raise ValueError(
                f"USB autoinstall provisioning bundles support ubuntu/debian hosts, got {os_family!r}; "
                "use Raspberry Pi Imager or SSH onboarding for raspbian/arch hosts"
            )
        target_os = "ubuntu" if os_family == "ubuntu" else "debian"
        hostname = validate_hostname(_typed_or_override_str(resolved, "hostname", node.config.hostname))
        management_ip = validate_ip(_typed_or_override_str(resolved, "management_ip", node.config.management_ip))
        ssh_user = validate_linux_user(_typed_or_override_str(resolved, "ssh_user", node.config.ssh_user))
        if node.config.ssh_user == "root" or ssh_user == "root":
            raise ValueError(
                "USB provisioning requires a non-root admin ssh_user (e.g. 'operator' or 'ubuntu'), not 'root'"
            )
        arcus_profile = validate_slug(
            _typed_or_override_str(resolved, "arcus_profile", node.config.arcus_profile or resolved.profile_id),
            "arcus_profile",
        )
        packages = _validate_debian_packages(
            _resolved_str_list(resolved, "packages", list(_REQUIRED_BOOTSTRAP_PACKAGES))
        )
        if node.config.node_exporter and NODE_EXPORTER_APT_PACKAGE not in packages:
            packages = [*packages, NODE_EXPORTER_APT_PACKAGE]
        resolved_dump = _allowlisted_resolved_dump(
            resolved,
            effective_values={
                "os_family": os_family,
                "hostname": hostname,
                "management_ip": management_ip,
                "ssh_user": ssh_user,
                "arcus_profile": arcus_profile,
                "keep_lightweight": node.config.keep_lightweight,
                "packages": packages,
            },
        )
        resolved_doc = json.dumps(resolved_dump, indent=2, sort_keys=True) + "\n"
        vault_sync_raw = (
            resolved_dump["values"].get("vault_sync") if isinstance(resolved_dump["values"], dict) else None
        )
        vault_sync_doc = (
            json.dumps(vault_sync_raw, indent=2, sort_keys=True) + "\n" if isinstance(vault_sync_raw, dict) else None
        )

        bootstrap_sh = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f"ARCUS_URL={shlex.quote(request.arcus_release_url)}\n"
            f"ARCUS_SHA256={shlex.quote(request.arcus_sha256)}\n"
            f"DOTFILES_URL={shlex.quote(request.dotfiles_repo_url)}\n"
            f"ARCUS_PROFILE={shlex.quote(arcus_profile)}\n"
            f"SSH_USER={shlex.quote(ssh_user)}\n"
            f"NODE_ID={shlex.quote(node.id)}\n"
            f"HUB_URL={shlex.quote(ticket.hub_url)}\n"
            'ENROLLMENT_FILE="/etc/homelab-fleet/enrollment.json"\n'
            'test -f "$ENROLLMENT_FILE"\n'
            "tmp=$(mktemp)\n"
            "TLS_DIR=$(mktemp -d)\n"
            'trap \'rm -rf "$tmp" "$TLS_DIR"\' EXIT\n'
            'curl -fsSL "$ARCUS_URL" -o "$tmp"\n'
            'printf "%s  %s\\n" "$ARCUS_SHA256" "$tmp" | sha256sum -c -\n'
            'install -m 0755 "$tmp" /usr/local/bin/arcus\n'
            "install -d -m 0700 /etc/wireguard\n"
            "if [[ ! -f /etc/wireguard/private.key ]]; then\n"
            "  umask 077\n"
            "  wg genkey | tee /etc/wireguard/private.key | wg pubkey > /etc/wireguard/public.key\n"
            "fi\n"
            "WG_PUBKEY=$(cat /etc/wireguard/public.key)\n"
            'SSH_HOME=$(getent passwd "$SSH_USER" | cut -d: -f6 || true)\n'
            'if [[ -z "$SSH_HOME" ]]; then\n'
            '  SSH_HOME="/home/${SSH_USER}"\n'
            "fi\n"
            'su - "$SSH_USER" -s /bin/bash -c '
            "'mkdir -p ~/.config ~/.local/state/arcus ~/.config/systemd/user/timers.target.wants'\n"
            'su - "$SSH_USER" -s /bin/bash -c '
            '\'test -d ~/.dotfiles || git clone --depth=1 -- "$1" ~/.dotfiles\' _ "$DOTFILES_URL"\n'
            'su - "$SSH_USER" -s /bin/bash -c '
            "'if [ -d ~/.config/arcus ] && [ ! -L ~/.config/arcus ]; then rm -rf ~/.config/arcus; fi; "
            "ln -sfn ~/.dotfiles ~/.config/arcus'\n"
            'su - "$SSH_USER" -s /bin/bash -c \'arcus on -y -- "$1" < /dev/null\' _ "$ARCUS_PROFILE"\n'
            "if [[ -f /etc/homelab-fleet/vault-sync-manifest.json ]]; then\n"
            '  su - "$SSH_USER" -s /bin/bash -c '
            "'install -d -m 0700 ~/.config/homelab-secrets && "
            "install -m 0644 /etc/homelab-fleet/vault-sync-manifest.json ~/.config/homelab-secrets/manifest.json'\n"
            "fi\n"
            "cat <<'UNIT' > \"${SSH_HOME}/.config/systemd/user/agents-sync.service\"\n"
            "[Unit]\n"
            "Description=Sync ~/.agents configuration from dotfiles repo\n"
            "[Service]\n"
            "Type=oneshot\n"
            'ExecStart=/bin/bash -lc \'git -C "$HOME/.dotfiles" pull --ff-only && '
            'if [[ -x "$HOME/.agents/launch.py" || -f "$HOME/.agents/launch.py" ]]; then '
            'python3 "$HOME/.agents/launch.py" sync; '
            'elif [[ -f "$HOME/.dotfiles/agents/launch.py" ]]; then '
            'python3 "$HOME/.dotfiles/agents/launch.py" sync; fi\'\n'
            "UNIT\n"
            "cat <<'TIMER' > \"${SSH_HOME}/.config/systemd/user/agents-sync.timer\"\n"
            "[Unit]\n"
            "Description=Periodic user-space ~/.agents sync\n"
            "[Timer]\n"
            "OnBootSec=2min\n"
            "OnUnitActiveSec=15min\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
            "TIMER\n"
            'ln -sf ../agents-sync.timer "${SSH_HOME}/.config/systemd/user/timers.target.wants/agents-sync.timer"\n'
            'chown -R "${SSH_USER}:${SSH_USER}" "${SSH_HOME}/.config/systemd"\n'
            'if ! loginctl enable-linger "$SSH_USER" 2>/dev/null; then\n'
            "  install -d -m 0755 /var/lib/systemd/linger\n"
            '  touch "/var/lib/systemd/linger/${SSH_USER}"\n'
            "fi\n"
            f"{tls_pin_check}"
            "python3 -c "
            "'import json,sys; d=json.load(open(sys.argv[1])); "
            'print(json.dumps({"node_id": sys.argv[2], "one_time_token": d["one_time_token"], '
            '"wireguard_public_key": sys.argv[3]}))\' "$ENROLLMENT_FILE" "$NODE_ID" "$WG_PUBKEY" '
            '| curl -fsSL ${CURL_TLS_ARGS[@]+"${CURL_TLS_ARGS[@]}"} -X POST "${HUB_URL}/api/enroll" \\\n'
            '  -H "content-type: application/json" \\\n'
            "  --data-binary @-\n"
            'shred -u "$ENROLLMENT_FILE" 2>/dev/null || rm -f "$ENROLLMENT_FILE"\n'
        )

        cloud_user_entry: dict[str, object] = {
            "name": ssh_user,
            "groups": ["adm", "sudo"],
            "shell": "/bin/bash",
            "lock_passwd": True,
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "ssh_authorized_keys": list(request.ssh_authorized_keys),
        }
        if target_os == "ubuntu":
            # Ubuntu 24.04 Subiquity: omit `identity` (mutually exclusive with `user-data.users`) so
            # cloud-init creates the SSH-key-only NOPASSWD sudo admin without embedding any password hash.
            late_copy = _cidata_copy_script("/target")
            user_data_doc: dict[str, object] = {
                "autoinstall": {
                    "version": 1,
                    "interactive-sections": [],
                    "ssh": {
                        "install-server": True,
                        "allow-pw": False,
                        "authorized-keys": list(request.ssh_authorized_keys),
                    },
                    "user-data": {
                        "hostname": hostname,
                        "manage_etc_hosts": True,
                        "disable_root": True,
                        "users": [cloud_user_entry],
                    },
                    "packages": packages,
                    "storage": {"layout": {"name": "lvm"}},
                    "late-commands": [
                        late_copy,
                        "curtin in-target --target=/target -- systemctl enable homelab-fleet-bootstrap.service",
                    ],
                }
            }
        else:
            # Debian cloud images / NoCloud: emit native cloud-init config (not Ubuntu Subiquity `autoinstall`).
            debian_copy = _cidata_copy_script("")
            user_data_doc = {
                "hostname": hostname,
                "manage_etc_hosts": True,
                "disable_root": True,
                "package_update": True,
                "packages": packages,
                "ssh_pwauth": False,
                "users": [cloud_user_entry],
                "runcmd": [
                    ["/bin/sh", "-c", debian_copy],
                    ["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "--now", "homelab-fleet-bootstrap.service"],
                ],
            }
        bootstrap_unit = (
            "[Unit]\n"
            "Description=homelab-fleet first-boot arcus bootstrap and hub enrollment\n"
            "After=network-online.target cloud-config.service\n"
            "Wants=network-online.target cloud-config.service\n"
            "ConditionPathExists=/etc/homelab-fleet/enrollment.json\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/local/sbin/homelab-fleet-bootstrap.sh\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        user_data = "#cloud-config\n" + _dump_yaml(user_data_doc)
        meta_data = _dump_yaml({"instance-id": node.id, "local-hostname": hostname})
        network_config = _dump_yaml(
            {
                "version": 2,
                "ethernets": {
                    "primary": {
                        "match": {"name": "e*"},
                        "dhcp4": False,
                        "addresses": [f"{management_ip}/{request.prefix_length}"],
                        "routes": [{"to": "default", "via": request.gateway_ip}],
                        "nameservers": {"addresses": [request.dns_ip]},
                    }
                },
            },
            sort_keys=False,
        )
        files = {
            "meta-data": meta_data,
            "user-data": user_data,
            "network-config": network_config,
            "enrollment.json": enrollment_doc,
            "profile.resolved.json": resolved_doc,
            "bootstrap/install.sh": bootstrap_sh,
            "bootstrap/homelab-fleet-bootstrap.service": bootstrap_unit,
        }
        if vault_sync_doc is not None:
            files["bootstrap/vault-sync-manifest.json"] = vault_sync_doc
    elif isinstance(node.config, TrueNasBladeConfig):
        target_os = "truenas_scale"
        hostname = validate_hostname(_typed_or_override_str(resolved, "hostname", node.config.hostname))
        management_ip = validate_ip(_typed_or_override_str(resolved, "management_ip", node.config.management_ip))
        zfs_pools = _validate_zfs_pools(_typed_or_override_str_list(resolved, "zfs_pools", node.config.zfs_pools))
        resolved_doc = (
            json.dumps(
                _allowlisted_resolved_dump(
                    resolved,
                    effective_values={
                        "hostname": hostname,
                        "management_ip": management_ip,
                        "zfs_pools": zfs_pools,
                    },
                ),
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        seed_json = (
            json.dumps(
                {
                    "mode": "post_install_seed",
                    "hostname": hostname,
                    "management_ip": management_ip,
                    "prefix_length": request.prefix_length,
                    "gateway_ip": request.gateway_ip,
                    "dns_ip": request.dns_ip,
                    "ssh_authorized_keys": request.ssh_authorized_keys,
                    "expected_zfs_pools": zfs_pools,
                    "hardware": _sanitize_bundle_hardware(resolved.values.get("hardware")),
                    "profile_id": resolved.profile_id,
                    "mixins": resolved.applied_mixins,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        register_sh = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f"NODE_ID={shlex.quote(node.id)}\n"
            f"BLADE_HOSTNAME={shlex.quote(hostname)}\n"
            f"MGMT_IP={shlex.quote(management_ip)}\n"
            f"HUB_URL={shlex.quote(ticket.hub_url)}\n"
            'BUNDLE_DIR="$(cd "$(dirname "$0")/.." && pwd)"\n'
            'SEED_FILE="${BUNDLE_DIR}/truenas-seed.json"\n'
            'ENROLLMENT_FILE="${BUNDLE_DIR}/enrollment.json"\n'
            'test -f "$SEED_FILE"\n'
            'if [[ ! -f "$ENROLLMENT_FILE" ]]; then\n'
            '  echo "Missing ${ENROLLMENT_FILE} (already redeemed or incomplete USB bundle). '
            'To re-enroll, run profiles.reset-enrollment for ${NODE_ID} and rebuild the USB bundle." >&2\n'
            "  exit 1\n"
            "fi\n"
            'test -f "${BUNDLE_DIR}/SHA256SUMS"\n'
            "if command -v sha256sum >/dev/null; then\n"
            "  SHA256=(sha256sum)\n"
            "else\n"
            "  SHA256=(shasum -a 256)\n"
            "fi\n"
            '(cd "$BUNDLE_DIR" && "${SHA256[@]}" -c SHA256SUMS >/dev/null)\n'
            "TLS_DIR=$(mktemp -d)\n"
            "trap 'rm -rf \"$TLS_DIR\"' EXIT\n"
            f"{tls_pin_check}"
            "SSH_KEYS=$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); "
            'print("\\n".join(s.get("ssh_authorized_keys", [])))\' "$SEED_FILE")\n'
            'ADMIN_UID=""\n'
            'MERGED_SSH_KEYS=""\n'
            'if [[ -n "$SSH_KEYS" ]]; then\n'
            '  USER_QUERY_JSON=$(midclt call user.query \'[["username","in",["truenas_admin","admin"]]]\')\n'
            "  ADMIN_INFO=$(python3 -c 'import json,sys\n"
            "try:\n"
            "  rows=json.loads(sys.argv[1])\n"
            "except ValueError:\n"
            '  sys.stderr.write("Invalid JSON returned by midclt user.query\\n")\n'
            "  sys.exit(1)\n"
            "if not isinstance(rows, list):\n"
            '  sys.stderr.write("Unexpected payload returned by midclt user.query\\n")\n'
            "  sys.exit(1)\n"
            'by_name={r.get("username"): r for r in rows if isinstance(r, dict) and "id" in r}\n'
            'chosen=by_name.get("truenas_admin") or by_name.get("admin")\n'
            "if not chosen:\n"
            '  sys.stderr.write("Failed to resolve TrueNAS admin user for SSH key installation\\n")\n'
            "  sys.exit(1)\n"
            'existing=[k.strip() for k in str(chosen.get("sshpubkey") or "").splitlines() if k.strip()]\n'
            "incoming=[k.strip() for k in sys.argv[2].splitlines() if k.strip()]\n"
            "merged=[]\n"
            "for k in existing + incoming:\n"
            "  if k not in merged:\n"
            "    merged.append(k)\n"
            'print(json.dumps({"id": chosen["id"], "sshpubkey": "\\n".join(merged)}))\' '
            '"$USER_QUERY_JSON" "$SSH_KEYS")\n'
            '  ADMIN_UID=$(python3 -c \'import json,sys; print(json.loads(sys.argv[1])["id"])\' "$ADMIN_INFO")\n'
            '  MERGED_SSH_KEYS=$(python3 -c \'import json,sys; print(json.dumps({"sshpubkey": '
            'json.loads(sys.argv[1])["sshpubkey"]}))\' "$ADMIN_INFO")\n'
            "fi\n"
            "NET_PAYLOAD=$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); "
            'print(json.dumps({"hostname": s["hostname"], "ipv4gateway": s["gateway_ip"], '
            '"nameserver1": s["dns_ip"]}))\' "$SEED_FILE")\n'
            'midclt call network.configuration.update "$NET_PAYLOAD" >/dev/null\n'
            'if [[ -n "$MERGED_SSH_KEYS" ]]; then\n'
            '  midclt call user.update "$ADMIN_UID" "$MERGED_SSH_KEYS" >/dev/null\n'
            "fi\n"
            "python3 -c "
            "'import json,sys; d=json.load(open(sys.argv[1])); "
            'print(json.dumps({"node_id": sys.argv[2], "one_time_token": d["one_time_token"]}))\' '
            '"$ENROLLMENT_FILE" "$NODE_ID" '
            '| curl -fsSL ${CURL_TLS_ARGS[@]+"${CURL_TLS_ARGS[@]}"} -X POST "${HUB_URL}/api/enroll" \\\n'
            '  -H "content-type: application/json" \\\n'
            "  --data-binary @-\n"
            'rm -f "$ENROLLMENT_FILE"\n'
            'echo "Enrolled TrueNAS SCALE blade ${BLADE_HOSTNAME} (${MGMT_IP})."\n'
        )
        files = {
            "truenas-seed.json": seed_json,
            "enrollment.json": enrollment_doc,
            "profile.resolved.json": resolved_doc,
            "bootstrap/register-blade.sh": register_sh,
        }
    else:
        raise ValueError(f"node kind {node.kind!r} does not support USB provisioning bundles")

    scan_bundle_for_secrets(files)
    checksums = _sha256_manifest(files)
    files["SHA256SUMS"] = "".join(f"{digest}  {path}\n" for path, digest in sorted(checksums.items()))
    return ProvisioningBundle(
        node_id=node.id,
        target_os=target_os,
        profile_id=resolved.profile_id,
        enrollment_token_id=ticket.token_id,
        files=files,
        sha256sums=checksums,
    )
