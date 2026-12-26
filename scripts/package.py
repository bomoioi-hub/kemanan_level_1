#!/usr/bin/env python3
"""Buat paket skill (ZIP) untuk diunggah ke platform yang mendukungnya."""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "ai-security-audit-skill"
KEEP = ["SKILL.md", "LICENSE", "modules", "core", "rules", "config", "templates", "dashboard", "adapters", "scripts/audit.py"]


def package_files():
    for item in KEEP:
        p = ROOT / item
        for f in sorted(p.rglob("*")) if p.is_dir() else [p]:
            if f.is_file() and "__pycache__" not in f.parts:
                yield f


def main():
    out = ROOT / "dist" / f"{NAME}.zip"
    out.parent.mkdir(exist_ok=True)
    n = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in package_files():
            z.write(f, f"{NAME}/{f.relative_to(ROOT).as_posix()}")
            n += 1
    print(f"{out.relative_to(ROOT).as_posix()} ({n} berkas)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
