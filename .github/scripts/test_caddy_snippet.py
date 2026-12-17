"""Run the snippet tests against the pinned official Linux Caddy release."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tarfile
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

VERSION = "2.11.9"
# SHA-256 from the caddyserver/caddy release asset metadata.
SHA256 = "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb"
RELEASE_URL = f"https://github.com/caddyserver/caddy/releases/download/v{VERSION}/caddy_{VERSION}_linux_amd64.tar.gz"


def main() -> None:
    """Verify the archive before extracting Caddy and running pytest."""
    if sys.platform != "linux" or platform.machine() != "x86_64":
        message = "The real Caddy snippet check requires Linux x86-64."
        if os.environ.get("GITHUB_ACTIONS") == "true":
            raise SystemExit(message)
        print(f"Skipping: {message}")
        return

    with TemporaryDirectory(prefix="fleet-caddy-") as scratch:
        directory = Path(scratch)
        archive = directory / "caddy.tar.gz"
        with urlopen(RELEASE_URL, timeout=60) as response, archive.open("wb") as output:
            shutil.copyfileobj(response, output)
        with archive.open("rb") as source:
            actual = file_digest(source, "sha256").hexdigest()
        if actual != SHA256:
            raise SystemExit(f"Caddy archive SHA-256 mismatch: expected {SHA256}, got {actual}")
        with tarfile.open(archive, "r:gz") as release:
            release.extract("caddy", directory, filter="data")

        binary = directory / "caddy"
        subprocess.run([str(binary), "version"], check=True)
        env = {**os.environ, "HOMELAB_FLEET_TEST_CADDY": str(binary), "HOMELAB_FLEET_RECORD_CADDY_ADAPT": "0"}
        subprocess.run(["uv", "run", "--locked", "pytest", "-q", "test/test_caddyfile_snippet.py"], env=env, check=True)


if __name__ == "__main__":
    main()
