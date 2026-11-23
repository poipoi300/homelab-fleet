"""Unattended USB provisioning bundle compiler with zero-secret safety verification."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.domain.profiles import ResolvedProfile
from homelab_fleet.domain.secrets import find_secret_violation
from homelab_fleet.domain.topology import (
    FleetNode,
    LinuxHostConfig,
    TrueNasBladeConfig,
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
_URL_SAFE_RE = re.compile(r"^https://[^\s\x00-\x1f\x7f]+$")


class BundleSecurityError(ValueError):
    """Raised when a provisioning bundle would leak long-lived secret material."""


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
        validate_no_control_chars(value, "hub_url")
        if not value.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("hub_url must use https:// (or loopback http:// for local testing)")
        return value.rstrip("/")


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
    arcus_version: str = Field(default="v0.4.0")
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
            raise ValueError(f"arcus_version {value!r} must be a pinned semver tag like 'v0.4.0' (never 'latest')")
        return value

    @field_validator("dotfiles_repo_url")
    @classmethod
    def _check_repo_url(cls, value: str) -> str:
        if not _URL_SAFE_RE.fullmatch(value):
            raise ValueError("dotfiles_repo_url must be a single-line https:// URL")
        return value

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
                raise ValueError(f"invalid OpenSSH public key format: {text[:32]!r}")
            cleaned.append(text)
        return cleaned


def scan_bundle_for_secrets(files: dict[str, str]) -> None:
    """Abort if any generated file contains a private key or long-lived secret pattern."""
    for path, content in sorted(files.items()):
        hit = find_secret_violation(content)
        if hit is not None:
            raise BundleSecurityError(f"refusing to emit USB bundle: {path!r} matched secret rule {hit!r}")


def _sha256_manifest(files: dict[str, str]) -> dict[str, str]:
    return {path: hashlib.sha256(content.encode("utf-8")).hexdigest() for path, content in sorted(files.items())}


def _resolved_str(resolved: ResolvedProfile, key: str, fallback: str) -> str:
    raw = resolved.values.get(key)
    return raw if isinstance(raw, str) and raw.strip() else fallback


def _resolved_str_list(resolved: ResolvedProfile, key: str, fallback: list[str]) -> list[str]:
    raw = resolved.values.get(key)
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return [str(item) for item in raw]
    return list(fallback)


def _dump_yaml(document: object) -> str:
    return yaml.safe_dump(document, sort_keys=True, default_flow_style=False, allow_unicode=False)


def build_usb_bundle(
    node: FleetNode,
    resolved: ResolvedProfile,
    request: BundleRequest,
    ticket: EnrollmentTicket,
) -> ProvisioningBundle:
    """Compile a resolved node and enrollment ticket into a verified zero-secret USB bundle."""
    if ticket.node_id != node.id:
        raise ValueError(f"enrollment ticket node {ticket.node_id!r} does not match target node {node.id!r}")

    enrollment_doc = (
        json.dumps(
            {
                "token_id": ticket.token_id,
                "node_id": ticket.node_id,
                "hub_url": ticket.hub_url,
                "hub_cert_sha256": ticket.hub_cert_sha256,
                "expires_at": ticket.expires_at,
                "one_time_token": ticket.one_time_token,
                "redeem_path": "/api/services/profiles/actions/redeem-enrollment",
                "note": "Single-use enrollment ticket; burned immediately on first-boot registration.",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    resolved_doc = json.dumps(resolved.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"

    files: dict[str, str]
    target_os: Literal["ubuntu", "debian", "truenas_scale"]

    if isinstance(node.config, LinuxHostConfig):
        os_family = _resolved_str(resolved, "os_family", node.config.os_family)
        if os_family not in {"ubuntu", "debian", "raspbian"}:
            raise ValueError(f"USB provisioning bundle requires ubuntu/debian host, got {os_family!r}")
        target_os = "ubuntu" if os_family == "ubuntu" else "debian"
        hostname = validate_hostname(_resolved_str(resolved, "hostname", node.config.hostname))
        management_ip = validate_ip(_resolved_str(resolved, "management_ip", node.config.management_ip))
        ssh_user = validate_linux_user(_resolved_str(resolved, "ssh_user", node.config.ssh_user))
        arcus_profile = validate_slug(
            _resolved_str(resolved, "arcus_profile", node.config.arcus_profile or resolved.profile_id),
            "arcus_profile",
        )
        packages = _resolved_str_list(resolved, "packages", ["curl", "git", "ca-certificates", "wireguard-tools"])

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
            f"HUB_CERT_SHA256={shlex.quote(ticket.hub_cert_sha256)}\n"
            'ENROLLMENT_FILE="/etc/homelab-fleet/enrollment.json"\n'
            'test -f "$ENROLLMENT_FILE"\n'
            "tmp=$(mktemp)\n"
            'trap "rm -f $tmp" EXIT\n'
            'curl -fsSL "$ARCUS_URL" -o "$tmp"\n'
            'printf "%s  %s\\n" "$ARCUS_SHA256" "$tmp" | sha256sum -c -\n'
            'install -m 0755 "$tmp" /usr/local/bin/arcus\n'
            "install -d -m 0700 /etc/wireguard\n"
            "if [[ ! -f /etc/wireguard/private.key ]]; then\n"
            "  umask 077\n"
            "  wg genkey | tee /etc/wireguard/private.key | wg pubkey > /etc/wireguard/public.key\n"
            "fi\n"
            "WG_PUBKEY=$(cat /etc/wireguard/public.key)\n"
            'su - "$SSH_USER" -c "mkdir -p ~/.local/share/arcus ~/.config/systemd/user"\n'
            'su - "$SSH_USER" -c "test -d ~/.dotfiles || git clone --depth=1 ${DOTFILES_URL} ~/.dotfiles"\n'
            'su - "$SSH_USER" -c "arcus profile select ${ARCUS_PROFILE} || true"\n'
            "cat <<'UNIT' > \"/home/${SSH_USER}/.config/systemd/user/agents-sync.service\"\n"
            "[Unit]\n"
            "Description=Sync ~/.agents configuration from dotfiles repo\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/bin/git -C %h/.dotfiles pull --ff-only\n"
            "UNIT\n"
            "cat <<'TIMER' > \"/home/${SSH_USER}/.config/systemd/user/agents-sync.timer\"\n"
            "[Unit]\n"
            "Description=Periodic user-space ~/.agents sync\n"
            "[Timer]\n"
            "OnBootSec=2min\n"
            "OnUnitActiveSec=15min\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
            "TIMER\n"
            'chown -R "${SSH_USER}:${SSH_USER}" "/home/${SSH_USER}/.config/systemd"\n'
            'PEER_CERT_SHA=$(openssl s_client -connect "${HUB_URL#https://}:443" -servername "${HUB_URL#https://}" '
            "</dev/null 2>/dev/null | openssl x509 -outform DER | sha256sum | awk '{print $1}')\n"
            'if [[ "$HUB_URL" == https://* && "$PEER_CERT_SHA" != "$HUB_CERT_SHA256" ]]; then\n'
            '  echo "Hub TLS certificate fingerprint mismatch" >&2\n'
            "  exit 1\n"
            "fi\n"
            "ONE_TIME_TOKEN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"one_time_token\"])' "
            '"$ENROLLMENT_FILE")\n'
            'curl -fsSL -X POST "${HUB_URL}/api/services/profiles/actions/redeem-enrollment" \\\n'
            '  -H "content-type: application/json" \\\n'
            '  -d "{\\"node_id\\":\\"${NODE_ID}\\",\\"one_time_token\\":\\"${ONE_TIME_TOKEN}\\",'
            '\\"wireguard_public_key\\":\\"${WG_PUBKEY}\\"}"\n'
            'shred -u "$ENROLLMENT_FILE" 2>/dev/null || rm -f "$ENROLLMENT_FILE"\n'
        )

        autoinstall_doc = {
            "autoinstall": {
                "version": 1,
                "identity": {
                    "hostname": hostname,
                    "username": ssh_user,
                    "password": "!",
                },
                "ssh": {
                    "install-server": True,
                    "allow-pw": False,
                    "authorized-keys": list(request.ssh_authorized_keys),
                },
                "packages": packages,
                "storage": {"layout": {"name": "lvm"}},
                "late-commands": [
                    "mkdir -p /target/etc/homelab-fleet",
                    "cp /cdrom/nocloud/enrollment.json /target/etc/homelab-fleet/enrollment.json",
                    "chmod 0600 /target/etc/homelab-fleet/enrollment.json",
                    "cp /cdrom/nocloud/bootstrap/install.sh /target/usr/local/sbin/homelab-fleet-bootstrap.sh",
                    "chmod 0755 /target/usr/local/sbin/homelab-fleet-bootstrap.sh",
                    (
                        "cp /cdrom/nocloud/bootstrap/homelab-fleet-bootstrap.service "
                        "/target/etc/systemd/system/homelab-fleet-bootstrap.service"
                    ),
                    "curtin in-target --target=/target -- systemctl enable homelab-fleet-bootstrap.service",
                ],
            }
        }
        bootstrap_unit = (
            "[Unit]\n"
            "Description=homelab-fleet first-boot arcus bootstrap and hub enrollment\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n"
            "ConditionPathExists=/etc/homelab-fleet/enrollment.json\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/local/sbin/homelab-fleet-bootstrap.sh\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        user_data = "#cloud-config\n" + _dump_yaml(autoinstall_doc)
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
            }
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
    elif isinstance(node.config, TrueNasBladeConfig):
        target_os = "truenas_scale"
        hostname = validate_hostname(_resolved_str(resolved, "hostname", node.config.hostname))
        management_ip = validate_ip(_resolved_str(resolved, "management_ip", node.config.management_ip))
        zfs_pools = _resolved_str_list(resolved, "zfs_pools", node.config.zfs_pools)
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
                    "hardware": resolved.values.get("hardware", {}),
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
            f"HUB_CERT_SHA256={shlex.quote(ticket.hub_cert_sha256)}\n"
            'BUNDLE_DIR="$(cd "$(dirname "$0")/.." && pwd)"\n'
            'ENROLLMENT_FILE="${BUNDLE_DIR}/enrollment.json"\n'
            'test -f "$ENROLLMENT_FILE"\n'
            'midclt call system.general.update "{\\"hostname\\": \\"${BLADE_HOSTNAME}\\"}" >/dev/null\n'
            'PEER_CERT_SHA=$(openssl s_client -connect "${HUB_URL#https://}:443" -servername "${HUB_URL#https://}" '
            "</dev/null 2>/dev/null | openssl x509 -outform DER | sha256sum | awk '{print $1}')\n"
            'if [[ "$HUB_URL" == https://* && "$PEER_CERT_SHA" != "$HUB_CERT_SHA256" ]]; then\n'
            '  echo "Hub TLS certificate fingerprint mismatch" >&2\n'
            "  exit 1\n"
            "fi\n"
            "ONE_TIME_TOKEN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"one_time_token\"])' "
            '"$ENROLLMENT_FILE")\n'
            'curl -fsSL -X POST "${HUB_URL}/api/services/profiles/actions/redeem-enrollment" \\\n'
            '  -H "content-type: application/json" \\\n'
            '  -d "{\\"node_id\\":\\"${NODE_ID}\\",\\"one_time_token\\":\\"${ONE_TIME_TOKEN}\\"}"\n'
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
