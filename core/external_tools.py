"""Pemindai pihak ketiga yang sudah terpasang. Tidak pernah memasang apa pun dan hanya berjalan dengan izin."""
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from .common import AsasError
from .audit_runner import add_finding
from .incremental_audit import Store, now

# jaringan: True berarti alat menghubungi layanan luar (daftar paket atau aturan ikut terkirim/terunduh)
TOOLS = {
    "bandit": {"exe": "bandit", "network": False, "for": {"python"}},
    "gitleaks": {"exe": "gitleaks", "network": False, "for": None},
    "composer": {"exe": "composer", "network": True, "for": {"laravel", "php"}, "needs": "composer.lock"},
    "npm": {"exe": "npm", "network": True, "for": {"node"}, "needs": "package-lock.json"},
    "pip-audit": {"exe": "pip-audit", "network": True, "for": {"python"}, "needs": "requirements.txt"},
}
MANUAL = ["semgrep", "trivy", "osv-scanner", "phpstan", "zap.sh"]
SEV = {"critical": (4, 5), "high": (3, 5), "moderate": (3, 3), "medium": (3, 3), "low": (2, 2), "info": (1, 1)}


def available():
    rows = [(n, bool(shutil.which(t["exe"])), "ya" if t["network"] else "tidak", "otomatis") for n, t in TOOLS.items()]
    return rows + [(n, bool(shutil.which(n)), "bergantung perintah", "manual") for n in MANUAL]


def _run(cmd, cwd, ok):
    exe = shutil.which(cmd[0])
    try:
        p = subprocess.run([exe] + cmd[1:], cwd=str(cwd), capture_output=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AsasError(f"{cmd[0]} gagal dijalankan: {exc.__class__.__name__}") from exc
    if p.returncode not in ok:
        raise AsasError(f"{cmd[0]} berhenti dengan kode {p.returncode}. Hasilnya tidak dipakai.")
    return p.stdout.decode("utf-8", "replace")


def _json(text, tool):
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AsasError(f"Keluaran {tool} bukan JSON yang valid. Hasilnya tidak dipakai.") from exc


def _dep(tool, pkg, version, adv, title, sev, file):
    lk = SEV.get((sev or "medium").lower(), (3, 3))
    return {"rule": f"{tool}:{adv}", "title": f"Dependency rentan: {pkg}", "module": "level-2", "control": "C2-25", "likelihood": lk[0], "impact": lk[1],
            "file": file, "evidence": f"{pkg} {version} - {adv}", "description": (title or adv)[:200],
            "effect": "Bergantung pada kerentanan paket; baca advisory terkait.", "recommendation": f"Perbarui {pkg} ke versi yang diperbaiki, lalu uji ulang.",
            "status": "FAIL", "refs": [adv, "OWASP A03:2025"], "fix": "lockfile"}


def parse_bandit(data, root):
    out = []
    for r in data.get("results", []):
        p = Path(r["filename"])
        p = p if p.is_absolute() else Path(root) / p
        rel = p.resolve().relative_to(Path(root).resolve()).as_posix()
        lk = SEV[r["issue_severity"].lower() if r["issue_severity"].lower() in SEV else "low"]
        cwe = (r.get("issue_cwe") or {}).get("id")
        out.append({"rule": "bandit:" + r["test_id"], "title": f"Bandit {r['test_id']}: {r['test_name']}", "module": "level-2", "control": "C2-10",
                    "likelihood": lk[0], "impact": lk[1], "file": rel, "line": r["line_number"], "evidence": f"baris {r['line_number']}: {r['test_name']}",
                    "description": r["issue_text"][:200], "effect": "Lihat penjelasan Bandit.", "recommendation": "Tinjau baris ini dan ganti dengan pola aman.",
                    "status": "FAIL" if r["issue_confidence"] == "HIGH" else "WARNING", "refs": [f"CWE-{cwe}"] if cwe else []})
    return out


def parse_gitleaks(data, root):
    out = []
    for r in data or []:
        p = Path(r["File"])
        p = p if p.is_absolute() else Path(root) / p
        try:
            rel = p.resolve().relative_to(Path(root).resolve()).as_posix()
        except ValueError:
            continue
        out.append({"rule": "gitleaks:" + r["RuleID"], "title": f"Rahasia terdeteksi: {r['RuleID']}", "module": "level-2", "control": "C2-23", "likelihood": 4,
                    "impact": 5, "file": rel, "line": r.get("StartLine", 0), "evidence": f"baris {r.get('StartLine', 0)} (nilai disamarkan)",
                    "description": r.get("Description", "")[:200], "effect": "Kredensial dapat disalahgunakan pembaca repositori.",
                    "recommendation": "Cabut kredensial, buat baru, simpan di env.", "status": "FAIL", "refs": ["CWE-798"], "fix": "env-secret"})
    return out


def parse_composer(data, root=None):
    out, adv = [], data.get("advisories") or {}
    for pkg, items in (adv.items() if isinstance(adv, dict) else []):
        for a in (items.values() if isinstance(items, dict) else items):
            out.append(_dep("composer", pkg, a.get("affectedVersions", ""), a.get("cve") or a.get("advisoryId", "?"), a.get("title"), a.get("severity"), "composer.lock"))
    return out


def parse_npm(data, root=None):
    if "vulnerabilities" not in data:
        raise AsasError("npm audit tidak mengembalikan daftar kerentanan. Hasilnya tidak dipakai.")
    out = []
    for pkg, v in data["vulnerabilities"].items():
        for a in v.get("via", []):
            if isinstance(a, dict):
                adv = (a.get("url") or "").rsplit("/", 1)[-1] or str(a.get("source"))
                out.append(_dep("npm", pkg, a.get("range", ""), adv, a.get("title"), a.get("severity"), "package-lock.json"))
    return out


def parse_pip(data, root=None):
    deps = data["dependencies"] if isinstance(data, dict) else data
    return [_dep("pip-audit", d["name"], d.get("version", ""), v["id"], v.get("description"), "medium", "requirements.txt") for d in deps for v in d.get("vulns", [])]


def run_tool(root, name, allowed=False):
    """Jalankan satu alat dan catat hasilnya. Mengembalikan jumlah temuan."""
    root = Path(root).resolve()
    if name not in TOOLS:
        raise AsasError("Alat yang didukung: " + ", ".join(TOOLS))
    if not allowed:
        raise AsasError(f"Menjalankan {name} memerlukan izin. Tambahkan --allow-tools setelah pengguna menyetujui.")
    if not shutil.which(TOOLS[name]["exe"]):
        raise AsasError(f"{name} belum terpasang. ASAS tidak memasang alat secara otomatis.")
    need = TOOLS[name].get("needs")
    if need and not (root / need).is_file():
        raise AsasError(f"{name} memerlukan {need} di akar proyek.")
    if name == "bandit":
        items = parse_bandit(_json(_run(["bandit", "-r", ".", "-f", "json", "-q", "-x", "./node_modules,./vendor,./.venv,./venv,./.audit,./tests"], root, (0, 1)), name), root)
    elif name == "gitleaks":
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "r.json"
            _run(["gitleaks", "dir", str(root), "--redact", "--no-banner", "--report-format", "json", "--report-path", str(rep), "--exit-code", "0"], tmp, (0,))
            items = parse_gitleaks(_json(rep.read_text(encoding="utf-8"), name), root)
    elif name == "composer":
        items = parse_composer(_json(_run(["composer", "audit", "--locked", "--format=json", "--no-plugins", "--no-interaction"], root, (0, 1, 2, 3)), name))
    elif name == "npm":
        items = parse_npm(_json(_run(["npm", "audit", "--json", "--package-lock-only", "--ignore-scripts"], root, (0, 1)), name))
    else:
        items = parse_pip(_json(_run(["pip-audit", "-r", need, "-f", "json", "--no-deps", "--disable-pip"], root, (0, 1)), name))
    seen = {add_finding(root, i, "tool")["id"] for i in items}
    store = Store(root)
    data = store.load("findings", {"counters": {}, "findings": [], "controls": {}})
    for f in data["findings"]:
        if f["method"] == "tool" and f["rule"].startswith(name + ":") and f["id"] not in seen and f["status"] in ("FAIL", "WARNING", "NEEDS REVIEW", "VERIFIED"):
            f.update(status="FIXED", fixed_at=now(), note=f"Tidak lagi dilaporkan {name}")
    store.save("findings", data)
    if name in ("composer", "npm", "pip-audit") and not seen:
        from .audit_runner import set_control
        set_control(root, "C2-25", "PASS", f"{name}: tidak ada advisory pada {need}", [need], "tool")
    return len(seen)
