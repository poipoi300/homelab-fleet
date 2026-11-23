"""Unattended USB provisioning bundle compiler with zero-secret safety verification."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.domain.profiles import ResolvedProfile
from homelab_fleet.domain.topology import (
    FleetNode,
    LinuxHostConfig,
    TrueNasBladeConfig,
    validate_ip,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("github-pat", re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{16,}")),
    ("inline-password", re.compile(r"(?i)(?:bitwarden_master|authelia_jwt_secret|password_plaintext)\s*[:=]")),
)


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


class ProvisioningBundle(BaseModel):
    """Deterministic file tree ready to write onto a FAT32 CIDATA or installer USB."""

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
    arcus_release_url: str = "https://github.com/grunclepug/arcus/releases/latest/download/arcus"
    arcus_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    dotfiles_repo_url: str = "https://github.com/poipoi300/dotfiles.git"

    @field_validator("gateway_ip", "dns_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("ssh_authorized_keys")
    @classmethod
    def _check_pubkeys(cls, keys: list[str]) -> list[str]:
        cleaned: list[str] = []
        for key in keys:
            text = key.strip()
            if "PRIVATE KEY" in text:
                raise ValueError("ssh_authorized_keys must contain public keys only, never private keys")
            if not text.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
                raise ValueError(f"unsupported SSH public key format: {text[:24]!r}")
            cleaned.append(text)
        return cleaned


def scan_bundle_for_secrets(files: dict[str, str]) -> None:
    """Abort if any generated file contains a private key or long-lived secret pattern."""
    for path, content in sorted(files.items()):
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(content):
                raise BundleSecurityError(f"refusing to emit USB bundle: {path!r} matched secret rule {label!r}")


def _sha256_manifest(files: dict[str, str]) -> dict[str, str]:
    return {path: hashlib.sha256(content.encode("utf-8")).hexdigest() for path, content in sorted(files.items())}


def build_usb_bundle(
    node: FleetNode,
    resolved: ResolvedProfile,
    request: BundleRequest,
    ticket: EnrollmentTicket,
) -> ProvisioningBundle:
    """Compile a resolved node and enrollment ticket into an unattended USB bundle."""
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
                "note": "Single-use enrollment ticket; burned immediately on first-boot registration.",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    files: dict[str, str]
    target_os: Literal["ubuntu", "debian", "truenas_scale"]

    if isinstance(node.config, LinuxHostConfig):
        if node.config.os_family not in {"ubuntu", "debian", "raspbian"}:
            raise ValueError(f"USB provisioning bundle requires ubuntu/debian host, got {node.config.os_family!r}")
        target_os = "ubuntu" if node.config.os_family == "ubuntu" else "debian"
        arcus_profile = node.config.arcus_profile or resolved.profile_id
        keys_yaml = "\n".join(f"        - {key}" for key in request.ssh_authorized_keys)
        user_data = (
            "#cloud-config\n"
            f"hostname: {node.config.hostname}\n"
            "manage_etc_hosts: true\n"
            "users:\n"
            f"  - name: {node.config.ssh_user}\n"
            "    groups: [sudo]\n"
            "    shell: /bin/bash\n"
            "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
            "    ssh_authorized_keys:\n"
            f"{keys_yaml}\n"
            "runcmd:\n"
            "  - [bash, /mnt/cidata/bootstrap/install.sh]\n"
        )
        meta_data = f"instance-id: {node.id}\nlocal-hostname: {node.config.hostname}\n"
        network_config = (
            "version: 2\n"
            "ethernets:\n"
            "  primary:\n"
            "    match:\n"
            "      name: 'e*'\n"
            "    dhcp4: false\n"
            f"    addresses: [{node.config.management_ip}/{request.prefix_length}]\n"
            "    routes:\n"
            f"      - to: default\n        via: {request.gateway_ip}\n"
            "    nameservers:\n"
            f"      addresses: [{request.dns_ip}]\n"
        )
        bootstrap_sh = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f"ARCUS_URL={request.arcus_release_url!r}\n"
            f"ARCUS_SHA256={request.arcus_sha256!r}\n"
            f"DOTFILES_URL={request.dotfiles_repo_url!r}\n"
            f"ARCUS_PROFILE={arcus_profile!r}\n"
            "tmp=$(mktemp)\n"
            'trap "rm -f $tmp" EXIT\n'
            'curl -fsSL "$ARCUS_URL" -o "$tmp"\n'
            'printf "%s  %s\\n" "$ARCUS_SHA256" "$tmp" | sha256sum -c -\n'
            'install -m 0755 "$tmp" /usr/local/bin/arcus\n'
            'echo "Bootstrap complete for profile ${ARCUS_PROFILE}; ready for hub enrollment."\n'
        )
        files = {
            "meta-data": meta_data,
            "user-data": user_data,
            "network-config": network_config,
            "enrollment.json": enrollment_doc,
            "profile.resolved.json": json.dumps(resolved.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            "bootstrap/install.sh": bootstrap_sh,
        }
    elif isinstance(node.config, TrueNasBladeConfig):
        target_os = "truenas_scale"
        seed_json = (
            json.dumps(
                {
                    "hostname": node.config.hostname,
                    "management_ip": node.config.management_ip,
                    "prefix_length": request.prefix_length,
                    "gateway_ip": request.gateway_ip,
                    "dns_ip": request.dns_ip,
                    "ssh_authorized_keys": request.ssh_authorized_keys,
                    "expected_zfs_pools": node.config.zfs_pools,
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
            f'echo "Registering TrueNAS blade {node.config.hostname} ({node.config.management_ip}) with fleet hub."\n'
            'test -f "$(dirname "$0")/../enrollment.json"\n'
        )
        files = {
            "truenas-seed.json": seed_json,
            "enrollment.json": enrollment_doc,
            "profile.resolved.json": json.dumps(resolved.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            "bootstrap/register-blade.sh": register_sh,
        }
    else:
        raise ValueError(f"node kind {node.kind!r} does not support unattended USB provisioning bundles")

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
