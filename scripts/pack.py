#!/usr/bin/env python3
"""Build release archive dist/warp-pool-<version>.tar.gz and dist/SHA256SUMS.txt."""
import hashlib
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
FILES = [
    "warp_pool.py",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    ".dockerignore",
    "README.md",
    "pyproject.toml",
]


def main() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = meta["project"]["version"]
    name = meta["project"]["name"]

    DIST.mkdir(parents=True, exist_ok=True)
    archive_name = f"{name}-{version}.tar.gz"
    archive_path = DIST / archive_name

    # Deterministic tarball (sorted files, fixed mtime/uid/gid)
    with tarfile.open(archive_path, "w:gz", compresslevel=9) as tar:
        for rel in sorted(FILES):
            src = ROOT / rel
            if not src.is_file():
                raise FileNotFoundError(f"Missing release file: {rel}")
            info = tar.gettarinfo(src, arcname=f"{name}-{version}/{rel}")
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = 0
            with src.open("rb") as fh:
                tar.addfile(info, fh)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sums_path = DIST / "SHA256SUMS.txt"
    sums_path.write_text(f"{digest}  {archive_name}\n", encoding="utf-8")

    print(f"Packed {archive_path.relative_to(ROOT)} ({archive_path.stat().st_size} bytes)")
    print(f"SHA256 {digest}  {archive_name}")


if __name__ == "__main__":
    main()
