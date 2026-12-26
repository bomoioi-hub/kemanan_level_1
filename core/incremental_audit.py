"""Riwayat audit di .audit/: hash berkas, penggabungan temuan, dan perbandingan antar-audit."""
import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .common import OPEN, SKILL_ROOT, AsasError, load_json, read_text, save_json, sha256_file
from .scanner import PREFIX


def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def engine_signature():
    """Berubah bila aturan atau mesin berubah, sehingga cache lama tidak dipakai."""
    h = hashlib.sha256(__version__.encode())
    for p in sorted((SKILL_ROOT / "rules").glob("*.json")) + [SKILL_ROOT / "config" / n for n in ("evidence.json", "controls.json")] + [SKILL_ROOT / "core" / "scanner.py"]:
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


class Store:
    FILES = ("project-profile", "findings", "file-hashes", "audit-summary", "audit-history")

    def __init__(self, root):
        self.root = Path(root)
        self.dir = self.root / ".audit"
        if self.dir.is_symlink():
            raise AsasError(".audit adalah symlink. Audit dihentikan agar hasil tidak tertulis di lokasi lain.")

    def load(self, name, default):
        return load_json(self.dir / f"{name}.json", default)

    def save(self, name, data):
        self.dir.mkdir(exist_ok=True)
        guard = self.dir / ".gitignore"
        if not guard.exists():  # seluruh isi .audit otomatis diabaikan Git tanpa mengubah .gitignore proyek
            guard.write_text("*\n", encoding="utf-8")
        save_json(self.dir / f"{name}.json", data)

    def clear(self):
        """Hapus hanya berkas milik ASAS."""
        if not self.dir.exists():
            return False
        for n in self.FILES:
            (self.dir / f"{n}.json").unlink(missing_ok=True)
        reports = self.dir / "reports"
        if reports.is_dir() and not reports.is_symlink():
            shutil.rmtree(reports)
        (self.dir / ".gitignore").unlink(missing_ok=True)
        try:
            self.dir.rmdir()
        except OSError:
            pass
        return True


def hash_files(root, rels):
    out = {}
    for rel in rels:
        try:
            out[rel] = sha256_file(root / rel)
        except OSError:
            continue
    return out


def diff_hashes(old, new):
    return {rel for rel, h in new.items() if old.get(rel, {}).get("h") != h}


def related_files(root, changed, candidates, limit=20):
    """Berkas yang menyebut nama berkas yang berubah; perlu ditinjau karena dapat terdampak."""
    stems = {}
    for rel in changed:
        stem = rel.rsplit("/", 1)[-1].split(".")[0]
        if len(stem) > 4 and stem.lower() not in ("index", "config", "routes", "utils", "models", "views", "header", "footer", "style"):
            stems[stem] = rel
    out = []
    for rel in candidates:
        if rel in changed or rel.endswith((".md", ".css", ".json", ".txt")):
            continue
        text = read_text(root / rel) or ""
        hit = next((s for s in stems if s in text), None)
        if hit:
            out.append({"file": rel, "karena": stems[hit]})
            if len(out) >= limit:
                break
    return out


def next_id(module, store):
    prefix = PREFIX.get(module, "SEC")
    n = store["counters"].get(prefix, 0) + 1
    store["counters"][prefix] = n
    return f"{prefix}-{n:03d}"


def merge(store, fresh, scanned, active_rules, root, risk, date):
    """Gabungkan hasil pindai baru dengan riwayat. Mengembalikan jumlah baru, diperbaiki, dan muncul kembali."""
    stats = {"baru": 0, "diperbaiki": 0, "muncul_kembali": 0}
    old = store["findings"]
    by_fp = {f["fingerprint"]: f for f in old}
    matched, pending = set(), []
    for f in fresh:
        prev = by_fp.get(f["fingerprint"])
        if prev is None:
            pending.append(f)
            continue
        matched.add(f["fingerprint"])
        if f["method"] == prev["method"] and prev["status"] not in ("VERIFIED", "NOT APPLICABLE") and not prev.get("reviewed_at"):
            prev.update(risk.assess(f["likelihood"], f["impact"], f.get("context", "")), status=f["status"] if prev["status"] != "FIXED" else "FIXED")
        f.pop("context", None)
        prev.update(line=f["line"], evidence=f["evidence"], last_seen=date)
        if prev["status"] == "FIXED":
            prev.update(status=f["status"], note="Muncul kembali setelah pernah diperbaiki")
            stats["muncul_kembali"] += 1

    def gone(f):
        if f["fingerprint"] in matched or f["method"] != "static" or f["status"] not in OPEN | {"NOT APPLICABLE"}:
            return False
        if f["rule"] not in active_rules:
            return False
        return f["file"] == "(proyek)" or f["line"] == 0 or f["file"] in scanned or not (root / f["file"]).exists()

    vanished = [f for f in old if gone(f)]
    for f in pending:  # baris berubah tetapi masalahnya sama: pertahankan ID
        twin = next((v for v in vanished if v["rule"] == f["rule"] and v["file"] == f["file"]), None)
        f.update(risk.assess(f["likelihood"], f["impact"], f.pop("context", "")), last_seen=date, note="")
        if twin:
            vanished.remove(twin)
            f.update(id=twin["id"], first_seen=twin["first_seen"], note="Baris berubah, masalah masih terdeteksi")
            old[old.index(twin)] = f
        else:
            f.update(id=next_id(f["module"], store), first_seen=date)
            old.append(f)
            stats["baru"] += 1
    for f in vanished:
        if f["status"] in OPEN:
            stats["diperbaiki"] += 1
            exists = f["file"] == "(proyek)" or (root / f["file"]).exists()
            f.update(status="FIXED", fixed_at=date, note="Pola tidak lagi terdeteksi" if exists else "Berkas dihapus")
    for f in old:  # penilaian manual gugur bila berkasnya berubah
        if f["method"] in ("manual", "dynamic") and f["status"] in OPEN and f["file"] in scanned and f.get("file_hash") not in (None, scanned[f["file"]]):
            f.update(status="NEEDS REVIEW", note="Berkas berubah sejak temuan dicatat")
    return stats


