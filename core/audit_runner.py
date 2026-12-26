"""Alur audit: pemilihan cakupan, pemindaian, penggabungan riwayat, status kontrol, dan ringkasan."""
import hashlib
import http.client
import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit

from .common import OPEN, SKILL_ROOT, STATUSES, AsasError, git_changed, load_json, mask, mask_all, read_text, sha256_file, walk
from .incremental_audit import Store, diff_hashes, engine_signature, hash_files, merge, next_id, now, related_files
from .project_detector import ALL_MODULES, detect, framework_label, relevant_modules
from .risk_engine import RiskEngine
from .scanner import PROJECT_RULES, absent_findings, dedupe, load_rules, project_findings, scan_file

L1 = "C1-"
EVIDENCE_ENOUGH = 25


def _c2(*n):
    return {f"C2-{i:02d}" for i in n}


# perintah -> (modul temuan, kontrol). None berarti semua yang relevan.
SCOPES = {
    "SECURITY": (None, None), "LEVEL 1-2": (None, None), "FULL": (None, None), "CHANGES": (None, None),
    "LEVEL 1": (None, L1), "LEVEL 2": (None, "L2"),
    "GPS": ({"gps"}, "C-GPS"), "CAMERA": ({"camera"}, "C-CAM"), "ATTENDANCE": ({"attendance"}, ("C-ATT", "C-ACC")),
    "API": ({"api"}, _c2(18, 19, 20, 21, 22)), "DATABASE": ({"database"}, _c2(12, 26, 29, 31)),
    "AUTH": ({"authentication", "authorization"}, _c2(1, 2, 3, 4, 5, 6, 7, 8, 9, 14, 22, 32, 33)),
    "PRIVACY": ({"privacy"}, ("C-PRIV", "C2-29", "C2-30", "C2-34")),
    "LARAVEL": ({"laravel"}, _c2(2, 10, 12, 13, 14, 15, 23) | {"C1-10", "C1-12"}),
    "XAMPP": ({"server"}, _c2(26) | {"C1-06", "C1-09", "C1-10", "C1-16"}),
}
MODULE_FILES = {"attendance": "attendance-security", "api": "api-security", "database": "database-security", "gps": "gps-security",
                "camera": "camera-security", "privacy": "privacy-security", "laravel": "laravel-security", "server": "server-security",
                "platform": "platform-security"}


def in_controls(cid, sel):
    if sel is None:
        return True
    if sel == "L2":
        return not cid.startswith(L1)
    if isinstance(sel, set):
        return cid in sel
    return cid.startswith(sel)


def in_scope(f, scope):
    mods, ctrl = SCOPES[scope]
    if mods is None:
        return in_controls(f["control"], ctrl)
    return f["module"] in mods or in_controls(f["control"], ctrl)


def _context(f, cfg):
    parts = set(f["file"].lower().split("/")[:-1])
    if parts & set(cfg["test_dirs"]) and f["rule"] != "SECRET-TOKEN":
        f["likelihood"] = max(1, f["likelihood"] - 2)
        f.update(status="NEEDS REVIEW", context="likelihood diturunkan 2: kode uji")
    return f


def run_audit(root, scope, cfg, mode="eco", since=None, exclude=(), force_full=False):
    root = Path(root).resolve()
    if not root.is_dir():
        raise AsasError("Folder proyek tidak ditemukan.")
    if scope not in SCOPES:
        raise AsasError(f"Cakupan tidak dikenal: {scope}")
    store, risk, date = Store(root), RiskEngine(), now()
    files = walk(root, cfg, exclude)
    if not files["text"]:
        raise AsasError("Tidak ada berkas kode yang dapat diperiksa di folder ini.")
    tech = detect(root, files)
    modules = list(ALL_MODULES) if scope == "FULL" else relevant_modules(tech)
    state = store.load("file-hashes", {"engine": "", "files": {}})
    fstore = store.load("findings", {"counters": {}, "findings": [], "controls": {}})
    profile = store.load("project-profile", {})
    entries, sig = state["files"], engine_signature()
    hashes = hash_files(root, files["text"])
    lock_hashes = hash_files(root, files["locks"])
    changed = diff_hashes(entries, hashes)
    has_base = bool(entries) and state["engine"] == sig
    reason, partial = "", False
    if force_full or scope == "FULL" or mode == "deep":
        kind, target = "penuh", set(hashes)
    elif not has_base and scope == "CHANGES":
        git_set = git_changed(root, since)
        if git_set is None:
            kind, target, reason = "penuh", set(hashes), "belum ada riwayat audit dan bukan repositori Git"
        else:
            kind, target, partial = "perubahan Git", git_set & set(hashes), True
    elif not has_base:
        kind, target = "penuh", set(hashes)
        reason = "aturan pemeriksaan diperbarui" if entries else ""
    else:
        target = set(changed)
        if scope == "CHANGES" and since:
            target |= (git_changed(root, since) or set()) & set(hashes)
        kind = "inkremental"
        if set(profile.get("technologies", {})) != set(tech) or profile.get("modules") != modules:
            kind, reason, target = "penuh", "teknologi atau modul berubah", set(hashes)
        elif len(changed) > cfg["full_audit_change_ratio"] * len(hashes) and len(changed) > 5:
            kind, reason, target = "penuh", "sebagian besar berkas berubah", set(hashes)

    rules = [r for r in load_rules() if r["module"] in modules and ("tech" not in r or set(r["tech"]) & set(tech)) and set(r.get("tech_all", ())) <= set(tech)]
    controls, evidence_defs = load_json(SKILL_ROOT / "config" / "controls.json"), load_json(SKILL_ROOT / "config" / "evidence.json")
    fresh, unread = [], []
    kept = {rel: e for rel, e in entries.items() if rel in hashes and state["engine"] == sig}
    # penunjuk bukti cukup dari beberapa berkas; setelah itu pencarian dihentikan agar proyek besar tetap cepat
    hits = {}
    for rel in kept.keys() - target:
        for name in kept[rel]["ev"]:
            hits[name] = hits.get(name, 0) + 1
    for rel in sorted(target):
        text = read_text(root / rel)
        if text is None:
            unread.append(rel)
            continue
        found, ev = scan_file(rel, text, rules, {k: d for k, d in evidence_defs.items() if hits.get(k, 0) < EVIDENCE_ENOUGH},
                              [c for c in controls if hits.get(c["id"], 0) < EVIDENCE_ENOUGH])
        for name in ev:
            hits[name] = hits.get(name, 0) + 1
        fresh += found
        kept[rel] = {"h": hashes[rel], "ev": ev}
    evidence = {}
    for rel in sorted(kept):
        for name, line in kept[rel]["ev"].items():
            evidence.setdefault(name, []).append(f"{rel}:{line}")
    active = {r["id"] for r in rules if r.get("type") != "absent"} | {r["id"] for r in PROJECT_RULES if r["module"] in modules}
    fresh += [f for f in project_findings(root, files, tech) if f["module"] in modules]
    if not partial:  # ketiadaan hanya dapat disimpulkan bila seluruh berkas sudah pernah dibaca
        fresh += absent_findings(rules, tech, evidence)
        active |= {r["id"] for r in rules if r.get("type") == "absent"}
    fresh = [_context(f, cfg) for f in dedupe(fresh)]
    stats = merge(fstore, fresh, {r: hashes[r] for r in target}, active, root, risk, date)

    locks_changed = [k for k, h in lock_hashes.items() if profile.get("locks", {}).get(k) not in (None, h)]
    store.save("file-hashes", {"engine": sig, "files": kept})
    store.save("project-profile", {"name": profile.get("name") or root.name, "technologies": tech, "framework": framework_label(tech),
                                   "modules": modules, "locks": lock_hashes, "partial": partial, "updated": date})
    store.save("findings", fstore)
    meta = {"date": date, "command": f"AUDIT {scope}", "mode": mode, "kind": kind, "reason": reason, "scanned": len(target) - len(unread),
            "total_files": len(hashes), "skipped_large": files["skipped_large"], "unread": unread, "excluded": list(exclude),
            "stats": stats, "partial": partial, "locks_changed": locks_changed,
            "related": related_files(root, target, files["text"]) if scope == "CHANGES" and target else []}
    summary = summarize(root, scope, meta, evidence)
    history = store.load("audit-history", [])
    history.append({k: summary[k] for k in ("date", "command", "mode", "kind", "scanned", "stats", "counts", "coverage")})
    store.save("audit-history", history[-cfg["history_limit"]:])
    return summary


def _collect_evidence(store):
    ev = {}
    for rel, e in sorted(store.load("file-hashes", {"files": {}})["files"].items()):
        for name, line in e["ev"].items():
            ev.setdefault(name, []).append(f"{rel}:{line}")
    return ev


def control_status(controls, findings, manual, evidence, tech, modules, partial, root):
    out = []
    rank = {"FAIL": 0, "VERIFIED": 1, "WARNING": 2, "NEEDS REVIEW": 3}
    for c in controls:
        row = {"id": c["id"], "module": c["module"], "title": c["title"], "pointers": evidence.get(c["id"], [])[:6]}
        open_f = [f for f in findings if f["control"] == c["id"] and f["status"] in OPEN]
        man = manual.get(c["id"])
        if man and any(not (root / p).exists() or sha256_file(root / p) != h for p, h in man.get("files", {}).items()):
            man = None
            row["note"] = "Penilaian lama gugur karena berkas berubah"
        if open_f:
            worst = min(open_f, key=lambda f: rank[f["status"]])["status"]
            row.update(status="FAIL" if worst == "VERIFIED" else worst, findings=[f["id"] for f in open_f][:10], method="temuan")
        elif man:
            row.update(status=man["status"], note=man.get("note", ""), method=man.get("method", "manual"))
        elif "tech" in c and not set(c["tech"]) & set(tech):
            row.update(status="NOT APPLICABLE", method="deteksi")
        elif c.get("auto") and not partial:
            row.update(status="PASS", note="Tidak ada pola yang terdeteksi pada kode", method="static")
        elif row["pointers"]:
            row.update(status="NEEDS REVIEW", method="bukti")
        else:
            row.update(status="NOT TESTED", method="-")
        out.append(row)
    return out


def summarize(root, scope, meta, evidence=None):
    """Hitung ulang ringkasan dari data tersimpan, dipakai setelah audit maupun setelah penandaan."""
    root, store, risk = Path(root).resolve(), Store(root), RiskEngine()
    profile = store.load("project-profile", {})
    fstore = store.load("findings", {"findings": [], "controls": {}})
    tech, modules = profile.get("technologies", {}), profile.get("modules", [])
    evidence = evidence if evidence is not None else _collect_evidence(store)
    ctrl_all = control_status(load_json(SKILL_ROOT / "config" / "controls.json"), fstore["findings"], fstore.get("controls", {}),
                              evidence, tech, modules, meta.get("partial", False), root)
    mods, sel = SCOPES[scope]
    ctrl = [c for c in ctrl_all if in_controls(c["id"], sel) or (mods and c["module"] in mods)]
    inside = [f for f in fstore["findings"] if in_scope(f, scope)]
    open_f = [f for f in inside if f["status"] in OPEN]
    outside = [f for f in fstore["findings"] if f["status"] in OPEN and not in_scope(f, scope)]
    counts = {en: sum(1 for f in open_f if f["level"] == lv) for lv, _, en in risk.labels()}
    applicable = [c for c in ctrl if c["status"] != "NOT APPLICABLE"]
    done = [c for c in applicable if c["status"] not in ("NOT TESTED", "NEEDS REVIEW")]
    summary = dict(meta, application=profile.get("name", root.name), framework=profile.get("framework", ""), technologies=tech,
                   modules=[m for m in modules if mods is None or m in mods], scope=scope, counts=counts, open=len(open_f),
                   verified=sum(f["status"] == "VERIFIED" for f in inside), fixed=sum(f["status"] == "FIXED" for f in inside),
                   dismissed=sum(f["status"] == "NOT APPLICABLE" for f in inside),
                   not_tested=sum(c["status"] == "NOT TESTED" for c in ctrl), needs_review=sum(c["status"] == "NEEDS REVIEW" for c in ctrl),
                   coverage=round(100 * len(done) / len(applicable)) if applicable else 0,
                   outside={"total": len(outside), "tinggi_kritis": sum(f["level"] >= 4 for f in outside)}, controls=ctrl)
    summary["state"] = "Completed" if not summary["not_tested"] and not summary["needs_review"] and not meta.get("partial") else "Partial"
    summary["module_files"] = sorted({f"modules/{MODULE_FILES.get(f['module'], f['module'])}.md" for f in open_f})
    store.save("audit-summary", summary)
    return summary


def last_summary(root, scope=None):
    root = Path(root).resolve()
    prev = Store(root).load("audit-summary", {})
    if not prev:
        raise AsasError("Belum ada hasil audit. Jalankan AUDIT SECURITY lebih dahulu.")
    keys = ("date", "command", "mode", "kind", "reason", "scanned", "total_files", "skipped_large", "unread", "excluded", "stats", "partial", "locks_changed", "related")
    return summarize(root, scope or prev["scope"], {k: prev[k] for k in keys})


def scoped_findings(root, scope, status=OPEN):
    items = [f for f in Store(root).load("findings", {"findings": []})["findings"] if in_scope(f, scope) and f["status"] in status]
    return sorted(items, key=lambda f: (-f["score"], f["id"]))


# ---------------------------------------------------------------- penilaian oleh AI atau manusia
def mark(root, fid, status, note="", likelihood=None, impact=None):
    store = Store(root)
    data = store.load("findings", {"findings": []})
    item = next((f for f in data["findings"] if f["id"] == fid.upper()), None)
    if item is None:
        raise AsasError(f"Temuan {fid} tidak ada.")
    if status not in STATUSES:
        raise AsasError("Status harus salah satu dari: " + ", ".join(STATUSES))
    if status in ("VERIFIED", "NOT APPLICABLE", "PASS", "FIXED") and not note.strip():
        raise AsasError(f"Status {status} memerlukan alasan melalui --note.")
    if likelihood or impact:
        item.update(RiskEngine().assess(likelihood or item["likelihood"], impact or item["impact"], "disesuaikan: " + (mask(note) or "tinjauan")))
    item.update(status=status, note=mask(note), reviewed_at=now())
    store.save("findings", data)
    return item


def set_control(root, cid, status, note, files=(), method="manual"):
    root = Path(root).resolve()
    known = {c["id"] for c in load_json(SKILL_ROOT / "config" / "controls.json")}
    if cid not in known:
        raise AsasError(f"Kontrol {cid} tidak ada.")
    if status not in ("PASS", "NOT APPLICABLE", "NOT TESTED", "NEEDS REVIEW"):
        raise AsasError("Kontrol hanya dapat diberi PASS, NOT APPLICABLE, NOT TESTED, atau NEEDS REVIEW. Untuk kelemahan, gunakan SECURITY ADD.")
    if not note.strip():
        raise AsasError("Penilaian kontrol memerlukan alasan melalui --note.")
    hashed = {_inside(root, p): None for p in files}
    for p in hashed:
        hashed[p] = sha256_file(root / p)
    if status == "PASS" and method == "manual" and not hashed:
        raise AsasError("PASS memerlukan --file sebagai bukti yang telah dibaca.")
    store = Store(root)
    data = store.load("findings", {"counters": {}, "findings": [], "controls": {}})
    data.setdefault("controls", {})[cid] = {"status": status, "note": mask(note), "files": hashed, "method": method, "date": now()}
    store.save("findings", data)


def _inside(root, rel):
    p = (root / rel).resolve()
    if root != p and root not in p.parents:
        raise AsasError("Berkas berada di luar proyek.")
    if not p.is_file():
        raise AsasError(f"Berkas tidak ditemukan: {rel}")
    return p.relative_to(root).as_posix()


REQUIRED = ("title", "module", "control", "likelihood", "impact", "file", "evidence", "description", "effect", "recommendation")


def add_finding(root, item, method="manual"):
    """Catat temuan hasil penalaran. Semua teks disamarkan sebelum disimpan."""
    root = Path(root).resolve()
    missing = [k for k in REQUIRED if item.get(k) in (None, "")]
    if missing:
        raise AsasError("Kolom wajib belum diisi: " + ", ".join(missing))
    if item["module"] not in ALL_MODULES:
        raise AsasError("Modul harus salah satu dari: " + ", ".join(ALL_MODULES))
    if item["control"] not in {c["id"] for c in load_json(SKILL_ROOT / "config" / "controls.json")}:
        raise AsasError(f"Kontrol {item['control']} tidak ada.")
    clean = mask_all({k: item[k] for k in REQUIRED + ("line", "refs", "note", "fix") if k in item})
    clean["evidence"] = str(clean["evidence"])[:300]
    line = clean.setdefault("line", 0)
    if isinstance(line, bool) or not isinstance(line, int) or line < 0:
        raise AsasError("line harus bilangan bulat nol atau lebih.")
    if clean["file"] != "(proyek)" and method == "manual":
        clean["file"] = _inside(root, clean["file"])
        clean["file_hash"] = sha256_file(root / clean["file"])
        if line > len((read_text(root / clean["file"]) or "").splitlines()):
            raise AsasError("Nomor baris melebihi panjang berkas.")
    status = item.get("status", "WARNING")
    if status not in OPEN:
        raise AsasError("Status awal temuan harus FAIL, WARNING, NEEDS REVIEW, atau VERIFIED.")
    store = Store(root)
    data = store.load("findings", {"counters": {}, "findings": [], "controls": {}})
    rule = item.get("rule", "AI-REVIEW")
    key = f"{rule}|{clean['file']}|{clean['title']}" + (f"|{clean['evidence']}" if method == "tool" else "")
    fp = hashlib.sha256(key.encode()).hexdigest()[:16]
    prev = next((f for f in data["findings"] if f["fingerprint"] == fp), None)
    clean.update(RiskEngine().assess(item["likelihood"], item["impact"]), status=status, method=method, rule=rule, fingerprint=fp, last_seen=now())
    clean.setdefault("refs", [])
    clean.setdefault("note", "")
    if prev:
        if prev["status"] in ("NOT APPLICABLE", "VERIFIED"):
            clean.update(status=prev["status"], note=prev["note"])
        prev.update(clean)
        clean = prev
    else:
        clean.update(id=next_id(clean["module"], data), first_seen=now())
        data["findings"].append(clean)
    store.save("findings", data)
    return clean


# ---------------------------------------------------------------- pengujian dinamis terbatas
HEADERS = {"C1-02": ("content-security-policy", "HDR-CSP"), "C1-03": ("x-content-type-options", "HDR-XCTO"),
           "C1-04": ("referrer-policy", "HDR-REFERRER"), "C1-05": ("permissions-policy", "HDR-PERMISSIONS")}


def dynamic_check(root, url, cfg, authorized=False):
    """Satu permintaan GET tanpa mengikuti pengalihan. Hanya untuk target yang diizinkan."""
    if not authorized:
        raise AsasError("Pengujian dinamis memerlukan izin eksplisit. Tambahkan --authorized hanya bila Anda pemilik atau pemegang izin target.")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username:
        raise AsasError("URL harus http atau https tanpa kredensial.")
    allowed = set(cfg["dynamic_local_hosts"]) | set(cfg["dynamic_allowed_hosts"])
    if u.hostname not in allowed:
        raise AsasError(f"Host {u.hostname} belum terdaftar. Tambahkan ke dynamic_allowed_hosts pada konfigurasi bila Anda memegang izinnya.")
    store = Store(root)
    if not store.load("audit-summary", {}):
        raise AsasError("Jalankan AUDIT SECURITY lebih dahulu.")
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kw = {"context": ssl.create_default_context()} if u.scheme == "https" else {}
    conn = cls(u.hostname, u.port, timeout=10, **kw)
    try:
        conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""), headers={"User-Agent": "ASAS-audit"})
        resp = conn.getresponse()
        headers = {}
        for k, v in resp.getheaders():
            headers.setdefault(k.lower(), []).append(v)
        code = resp.status
    except (OSError, http.client.HTTPException) as exc:
        raise AsasError(f"Target tidak dapat dihubungi: {exc.__class__.__name__}") from exc
    finally:
        conn.close()
    where, results = f"GET {u.scheme}://{u.netloc}{u.path or '/'} (HTTP {code})", []
    data = store.load("findings", {"findings": []})
    for cid, (name, rule) in HEADERS.items():
        item = next((f for f in data["findings"] if f["rule"] == rule and f["status"] != "FIXED"), None)
        present = name in headers
        if item and present:
            mark(root, item["id"], "NOT APPLICABLE", f"Header ada pada respons aktual: {where}")
        elif item:
            mark(root, item["id"], "VERIFIED", f"Header tidak ada pada respons aktual: {where}")
        if present:
            set_control(root, cid, "PASS", f"Header ada: {where}", method="dynamic")
        results.append((name, "ada" if present else "tidak ada"))
    base = {"module": "level-1", "file": "(proyek)", "status": "VERIFIED", "refs": ["OWASP A02:2025"]}
    leak = [f"{n}: {headers[n][0]}" for n in ("server", "x-powered-by") if n in headers and re.search(r"\d", headers[n][0])]
    if leak:
        add_finding(root, dict(base, rule="DYN-VERSION", title="Versi perangkat lunak tampil pada header respons", control="C1-06", likelihood=3, impact=1,
                               evidence="; ".join(leak), description=where, effect="Memudahkan pencocokan versi dengan kerentanan yang diketahui.",
                               recommendation="Gunakan ServerTokens Prod dan expose_php = Off.", fix="server-hardening"), "dynamic")
    results.append(("versi server", "terlihat" if leak else "tidak terlihat"))
    weak = []
    for c in headers.get("set-cookie", []):
        low = c.lower()
        lack = [a for a in ["httponly", "samesite"] + (["secure"] if u.scheme == "https" else []) if a not in low]
        if lack:
            weak.append(f"{c.split('=', 1)[0]}: tanpa {', '.join(lack)}")
    if weak:
        add_finding(root, dict(base, rule="DYN-COOKIE", title="Cookie respons tanpa atribut keamanan lengkap", control="C1-12", likelihood=3, impact=2,
                               evidence="; ".join(weak)[:300], description=where, effect="Cookie lebih mudah dibaca skrip atau terkirim lintas situs.",
                               recommendation="Lengkapi HttpOnly, SameSite, dan Secure. Cookie XSRF-TOKEN Laravel memang perlu terbaca JavaScript.", fix="cookie-flags"), "dynamic")
    results.append(("cookie", f"{len(weak)} bermasalah dari {len(headers.get('set-cookie', []))}"))
    return where, results
