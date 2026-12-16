"""Lab-only X.509 material for the E5 MQTT TLS/mTLS listener.

The CA, server and per-device client certificates are written under
``data/lab/certs/`` which is git-ignored. No public CA, no external host and no
credential is involved. Certificates are intentionally short-lived and
regenerated on demand.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_CERT_DIR = Path("data/lab/certs")
CA_CN = "Cerberus-Lab-CA"
SERVER_CN = "127.0.0.1"
# The TLS listener binds to loopback only, so the SAN must match that.
SERVER_SAN = "IP:127.0.0.1,DNS:localhost"
OBSERVER_NAME = "lab_observer"


class CertToolMissing(RuntimeError):
    """Raised when ``openssl`` is not available on this machine."""


@dataclass(frozen=True)
class LabCerts:
    directory: Path
    ca_crt: Path
    ca_key: Path
    server_crt: Path
    server_key: Path

    def client_crt(self, name: str) -> Path:
        return self.directory / f"client_{name}.crt"

    def client_key(self, name: str) -> Path:
        return self.directory / f"client_{name}.key"

    def has_client(self, name: str) -> bool:
        return self.client_crt(name).is_file() and self.client_key(name).is_file()

    def as_dict(self) -> dict[str, str]:
        return {
            "directory": str(self.directory),
            "ca_crt": str(self.ca_crt),
            "server_crt": str(self.server_crt),
        }


def find_openssl(explicit: str | None = None) -> str:
    candidate = explicit or os.environ.get("CERBERUS_OPENSSL") or shutil.which("openssl")
    if not candidate:
        # Windows installs from msys2/OpenSSL often miss PATH; check the two
        # common locations before failing closed.
        for guess in (
            r"C:\msys64\ucrt64\bin\openssl.exe",
            r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        ):
            if Path(guess).is_file():
                candidate = guess
                break
    if not candidate:
        raise CertToolMissing("openssl was not found; E5 MQTT mTLS cannot be generated")
    return candidate


def _run(openssl: str, args: list[str]) -> None:
    proc = subprocess.run(
        [openssl, *args],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args[:2])} failed: "
            f"{(proc.stderr or proc.stdout).strip()[:400]}"
        )


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _sign_client(openssl: str, certs: LabCerts, name: str, days: int) -> None:
    key = certs.client_key(name)
    csr = certs.directory / f"client_{name}.csr"
    _run(openssl, ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                   "-out", str(csr), "-subj", f"/CN={name}"])
    _run(openssl, ["x509", "-req", "-in", str(csr), "-CA", str(certs.ca_crt),
                   "-CAkey", str(certs.ca_key), "-CAcreateserial",
                   "-out", str(certs.client_crt(name)), "-days", str(days)])
    csr.unlink(missing_ok=True)


def generate_lab_certs(
    directory: str | Path = DEFAULT_CERT_DIR,
    devices: Iterable[str] = (),
    *,
    days: int = 30,
    force: bool = False,
    openssl: str | None = None,
) -> LabCerts:
    """Create (or reuse) a lab CA, server cert and one client cert per device."""
    cert_dir = Path(directory)
    cert_dir.mkdir(parents=True, exist_ok=True)
    certs = LabCerts(
        directory=cert_dir,
        ca_crt=cert_dir / "ca.crt",
        ca_key=cert_dir / "ca.key",
        server_crt=cert_dir / "server.crt",
        server_key=cert_dir / "server.key",
    )
    names = [str(d) for d in devices]
    if not names:
        raise ValueError("at least one device identity is required")

    if force:
        for pattern in ("*.crt", "*.key", "*.csr", "*.srl", "*.ext"):
            for path in cert_dir.glob(pattern):
                path.unlink(missing_ok=True)

    exe = find_openssl(openssl)
    needed = [
        certs.ca_crt, certs.ca_key, certs.server_crt, certs.server_key,
        *(certs.client_crt(n) for n in names),
        *(certs.client_key(n) for n in names),
    ]
    if all(p.is_file() for p in needed):
        return certs

    if not certs.ca_crt.is_file() or not certs.ca_key.is_file():
        _run(exe, ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                   "-keyout", str(certs.ca_key), "-out", str(certs.ca_crt),
                   "-days", str(days), "-subj", f"/CN={CA_CN}"])

    ext = cert_dir / "server.ext"
    _write(
        ext,
        "\n".join(
            [
                f"subjectAltName={SERVER_SAN}",
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "",
            ]
        ),
    )
    server_csr = cert_dir / "server.csr"
    _run(exe, ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(certs.server_key),
               "-out", str(server_csr), "-subj", f"/CN={SERVER_CN}"])
    _run(exe, ["x509", "-req", "-in", str(server_csr), "-CA", str(certs.ca_crt),
               "-CAkey", str(certs.ca_key), "-CAcreateserial", "-out", str(certs.server_crt),
               "-days", str(days), "-extfile", str(ext)])
    server_csr.unlink(missing_ok=True)

    for name in names:
        if certs.has_client(name):
            continue
        _sign_client(exe, certs, name, days)

    # Fail closed if the material does not chain to the lab CA.
    _run(exe, ["verify", "-CAfile", str(certs.ca_crt), str(certs.server_crt),
               *(str(certs.client_crt(n)) for n in names)])
    return certs
