"""Fungsi bersama: konfigurasi, penelusuran berkas, masking, JSON, dan Git."""
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
STATUSES = ["PASS", "FAIL", "WARNING", "NOT TESTED", "NOT APPLICABLE", "NEEDS REVIEW", "VERIFIED", "FIXED"]
OPEN = {"FAIL", "WARNING", "NEEDS REVIEW", "VERIFIED"}
LOCK_FILES = {"composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock", "bun.lock", "bun.lockb"}
MANIFESTS = {"composer.json", "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "pubspec.yaml", "Dockerfile"} | LOCK_FILES
TEXT_EXT = set("php html htm vue js jsx ts tsx mjs cjs py sql json yml yaml toml ini conf xml plist md txt env sh ps1 bat java kt dart swift ino cpp c h tf css phtml gradle pem key".split())
TEXT_NAMES = [".env*", ".htaccess", "Dockerfile*", "artisan", "Pipfile"]


class AsasError(Exception):
    """Kesalahan yang pesannya aman ditampilkan kepada pengguna."""


def load_json(path, default=None):
    path = Path(path)
    if not path.exists():
        if default is None:
            raise AsasError(f"Berkas tidak ditemukan: {path.name}")
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        raise AsasError(f"JSON tidak valid pada {path.name}: {exc}") from exc


def save_json(path, data):
    """Tulis secara atomik agar berkas tidak rusak bila proses terhenti."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_config(path=None):
    cfg = load_json(SKILL_ROOT / "config" / "audit-config.json")
    if path:
        cfg.update(load_json(path))
    return cfg


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def matches(rel, globs):
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(rel, g) or fnmatch.fnmatchcase(name, g) for g in globs)


def ext_of(rel):
    name = rel.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""


def is_text(rel):
    return ext_of(rel) in TEXT_EXT or matches(rel, TEXT_NAMES)


def walk(root, cfg, extra_exclude=()):
    """Daftar berkas proyek. Symlink tidak diikuti agar audit tidak keluar dari proyek."""
    root = Path(root)
    ignore = set(cfg["ignore_dirs"])
    out = {"text": [], "other": [], "locks": [], "skipped_large": []}
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = Path(base).relative_to(root).as_posix()
        rel_base = "" if rel_base == "." else rel_base + "/"
        dirs[:] = sorted(d for d in dirs if d not in ignore and (rel_base + d) not in cfg["ignore_paths"]
                         and not matches(rel_base + d, extra_exclude) and not (Path(base) / d).is_symlink())
        for name in sorted(files):
            rel, full = rel_base + name, Path(base) / name
            if full.is_symlink() or matches(rel, extra_exclude):
                continue
            if name in LOCK_FILES:
                out["locks"].append(rel)
            elif matches(rel, cfg["ignore_files"]) or not is_text(rel):
                out["other"].append(rel)
            else:
                try:
                    large = full.stat().st_size > cfg["max_file_kb"] * 1024
                except OSError:
                    continue
                out["skipped_large" if large else "text"].append(rel)
    return out


_cache = {}


def read_text(path):
    path = Path(path)
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
        if key not in _cache:
            if len(_cache) > 4000:
                _cache.clear()
            raw = path.read_bytes()
            enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            _cache[key] = raw.decode(enc, errors="replace").replace("\x00", "")
        return _cache[key]
    except OSError:
        return None


# ---------------------------------------------------------------- masking
def mask_value(value):
    return "****" if len(value) < 12 else value[:2] + "****"


_NAME = r"(?:password|passwd|pwd|secret|token|api[_-]?key|app_key|access[_-]?key|private[_-]?key|kata_?sandi|sandi|pass)"
_LITERAL_CALL = re.compile(r"(?i)\b(mysqli_connect|new\s+mysqli|new\s+PDO|pg_connect|WiFi\.begin|Hash::make|bcrypt|password_hash|setServer)(\s*\()([^)]*)")
_MASKS = [
    (re.compile(r"\b(AKIA|gh[pousr]_|github_pat_|xox[abprs]-|sk-ant-|sk-proj-|sk-|sk_live_|AIza)[A-Za-z0-9_\-]{8,}"), lambda m: m.group(1) + "****"),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?"), lambda m: "eyJ****"),
    (re.compile(r"(?i)(bearer\s+)[\w.\-+/=]{8,}"), lambda m: m.group(1) + "****"),
    (re.compile(r"(://[^:/\s@]+:)[^@\s/]+@"), lambda m: m.group(1) + "****@"),
    (re.compile(r"(?i)(" + _NAME + r"\w*(?:\[\])?['\"]?\]?\s*(?:=>|===?|=|:|,)\s*)(['\"])((?:(?!\2).)+)\2"),
     lambda m: m.group(1) + m.group(2) + mask_value(m.group(3)) + m.group(2)),
    (re.compile(r"(?m)^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:PASSWORD|PASS|SECRET|TOKEN|KEY|PWD)[A-Z0-9_]*[ \t]*=[ \t]*)([^\s('\"][^\s(]*)"),
     lambda m: m.group(1) + mask_value(m.group(2))),
    (re.compile(r"\b([A-Za-z0-9])[\w.+-]*@([\w-]+\.[\w.-]+)"), lambda m: m.group(1) + "***@" + m.group(2)),
    (re.compile(r"\b\d{16}\b"), lambda m: m.group(0)[:2] + "*" * 14),
    (re.compile(r"(?<!\d)(\+62|62|0)8\d{7,11}(?!\d)"), lambda m: m.group(1) + "8****"),
]


def _mask_call(m):
    args = re.sub(r"(['\"])((?:(?!\1).)+)\1", lambda s: s.group(1) + ("root" if s.group(2) == "root" else "****") + s.group(1), m.group(3))
    return m.group(1) + m.group(2) + args


def mask(text):
    """Samarkan kredensial dan data pribadi. Dipakai pada semua bukti sebelum disimpan."""
    if not isinstance(text, str):
        return text
    text = _LITERAL_CALL.sub(_mask_call, text)
    for rx, fn in _MASKS:
        text = rx.sub(fn, text)
    return text


def mask_all(obj):
    if isinstance(obj, dict):
        return {k: mask_all(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_all(v) for v in obj]
    return mask(obj)


# ---------------------------------------------------------------- Git
def git(root, *args):
    """Jalankan Git baca-saja. Hook dan fsmonitor dimatikan karena .git/config proyek
    yang diaudit tidak selalu tepercaya. Mengembalikan None bila Git tidak tersedia."""
    exe = shutil.which("git")
    if not exe:
        return None
    cmd = [exe, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-C", str(root)] + list(args)
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=60, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else None


def git_changed(root, since=None):
    """Berkas yang berubah terhadap `since` (bawaan HEAD), relatif terhadap root. None bila bukan repositori."""
    if since and since.startswith("-"):
        raise AsasError("Nilai --since tidak valid.")
    if git(root, "rev-parse", "--is-inside-work-tree") is None:
        return None
    diff = git(root, "diff", "--no-ext-diff", "--no-textconv", "--relative", "--name-only", "-z", since or "HEAD", "--")
    if diff is None:
        if since:
            raise AsasError(f"Referensi Git tidak dikenal: {since}")
        return None
    new = git(root, "ls-files", "--others", "--exclude-standard", "-z") or ""
    return {p for p in (diff + new).split("\0") if p}
