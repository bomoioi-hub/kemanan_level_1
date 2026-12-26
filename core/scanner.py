"""Mesin aturan. Membaca rules/*.json dan memeriksa berkas baris demi baris."""
import hashlib
import re
from functools import lru_cache

from .common import SKILL_ROOT, AsasError, ext_of, git, load_json, mask, matches, read_text

STATUS = {"high": "FAIL", "medium": "WARNING", "low": "NEEDS REVIEW"}
PREFIX = {"gps": "GPS", "camera": "CAM", "attendance": "ATT", "api": "API", "database": "DB", "authentication": "AUTH",
          "authorization": "AUTH", "privacy": "PRIV"}
COMMENT = re.compile(r"^\s*(?:<\?php\s+)?(//|#(?!\[)|\*|/\*|<!--|--\s|\{\{--)")
MAX_LINE = 2000


@lru_cache(maxsize=None)
def rx(pattern, flags=""):
    return re.compile(pattern, (re.I if "i" in flags else 0) | (re.M if "m" in flags else 0))


def load_rules(folder=None):
    rules, seen = [], set()
    for path in sorted((folder or SKILL_ROOT / "rules").glob("*.json")):
        for r in load_json(path):
            if r["id"] in seen:
                raise AsasError(f"ID aturan ganda: {r['id']}")
            seen.add(r["id"])
            try:
                for key in ("pattern", "unless", "unless_near", "unless_file", "if_file"):
                    if key in r:
                        rx(r[key], r.get("flags", "") + ("m" if key.endswith("_file") else ""))
            except re.error as exc:
                raise AsasError(f"Regex tidak valid pada {r['id']}: {exc}") from exc
            rules.append(r)
    return rules


def applies(rule, rel):
    if "skip_files" in rule and matches(rel, rule["skip_files"]):
        return False
    ext = rule.get("ext", [])
    if ext == "*":
        return True
    e = ext_of(rel)
    return e in ext or (e == "phtml" and "php" in ext) or matches(rel, rule.get("files", []))


# Pelacakan asal nilai secara sederhana: hanya dalam satu berkas dan satu fungsi.
SOURCE = {
    "php": re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\b|\$request->(?!validated|user|ip|method|session|route|header)\w|\brequest\((['\"]|\)->(input|get|query|post|all))|php://input"),
    "py": re.compile(r"\brequest\.(args|form|values|json|GET|POST|get_json|query_params|data)\b"),
    "js": re.compile(r"\breq(uest)?\.(query|body|params)\b"),
}
SOURCE.update({k: SOURCE["js"] for k in ("jsx", "ts", "tsx", "mjs", "cjs", "vue")})
CLEAN = re.compile(r"\(int\)|intval|\(float\)|floatval|escapeshell|htmlspecialchars|htmlentities|real_escape_string|filter_var|\bint\(|\bfloat\(|parseInt|Number\(|isset\s*\(\s*\$_\w+\[[^\]]*\]\s*\)\s*;|in_array|Hash::|md5\(")
ASSIGN = {"php": re.compile(r"\$(\w+)\s*\.?=(?![=>])(.*)")}
ASSIGN["py"] = re.compile(r"^\s*(\w+)\s*=(?!=)(.*)")
ASSIGN["js"] = re.compile(r"\b(?:const|let|var)?\s*(\w+)\s*=(?![=>])(.*)")
FUNC = re.compile(r"\bfunction\s+\w+\s*\(|^\s*(async\s+)?def\s+\w+")


def taint_lines(lines, ext):
    """Untuk tiap baris, kumpulan variabel yang saat itu berisi input pengguna mentah."""
    ext = "php" if ext == "phtml" else ext
    if ext not in SOURCE:
        return None
    src, assign, sigil = SOURCE[ext], ASSIGN.get(ext, ASSIGN["js"]), r"\$" if ext == "php" else r"\b"
    if not any(src.search(x) for x in lines):
        return [frozenset()] * len(lines)
    live, out = set(), []
    for line in lines:
        line = line[:MAX_LINE]
        if FUNC.search(line):
            live = set()
        out.append(frozenset(live))
        m = assign.search(line)
        if m:
            name, value = m.group(1), m.group(2)
            uses = any(re.search(sigil + re.escape(v) + r"\b", value) for v in live)
            if CLEAN.search(value):
                live.discard(name)
            elif src.search(value) or uses:
                live.add(name)
            elif ".=" not in line:
                live.discard(name)
    return out


def tainted_in(line, live, ext):
    """Nama sumber input yang dipakai pada baris ini, atau None."""
    if CLEAN.search(line):
        return None
    ext = "php" if ext == "phtml" else ext
    m = SOURCE[ext].search(line)
    if m:
        return m.group(0)
    sigil = r"\$" if ext == "php" else r"\b"
    return next(((("$" if ext == "php" else "") + v) for v in sorted(live) if re.search(sigil + r"\{?" * (ext == "php") + re.escape(v) + r"\b", line)), None)


def fingerprint(rule_id, rel, line_text, n):
    """Sidik jari dibuat dari baris yang sudah disamarkan, sehingga hash tidak dapat dipakai menebak rahasia."""
    norm = re.sub(r"\s+", " ", mask(line_text)).strip()
    return hashlib.sha256(f"{rule_id}|{rel}|{norm}|{n}".encode()).hexdigest()[:16]


def make(rule, rel, line_no, line_text, n=0, evidence=None):
    text = mask(line_text.strip())[:160] if evidence is None else evidence
    refs = [rule["cwe"], "OWASP " + rule["owasp"]] + ([rule["uu"]] if "uu" in rule else [])
    return {"rule": rule["id"], "title": rule["title"], "module": rule["module"], "control": rule["control"],
            "likelihood": rule["likelihood"], "impact": rule["impact"], "file": rel, "line": line_no, "evidence": text,
            "description": rule["description"], "effect": rule["effect"], "recommendation": rule["recommendation"],
            "fix": rule["fix"], "refs": refs, "status": STATUS[rule["confidence"]], "method": "static",
            "fingerprint": fingerprint(rule["id"], rel, line_text, n)}


def scan_file(rel, text, rules, evidence_defs, controls):
    """Kembalikan (temuan, bukti). Bukti adalah penunjuk baris untuk tinjauan AI."""
    lines = text.splitlines()
    env_like = rel.rsplit("/", 1)[-1].startswith(".env") or ext_of(rel) in ("ini", "conf")
    found, taint, ext = [], None, ext_of(rel)
    for rule in rules:
        if rule.get("type") == "absent" or not applies(rule, rel):
            continue
        fl = rule.get("flags", "")
        if "if_file" in rule and not rx(rule["if_file"], fl + "m").search(text):
            continue
        if "unless_file" in rule and rx(rule["unless_file"], fl + "m").search(text):
            continue
        pat, counts = rx(rule["pattern"], fl), {}
        if not rx(rule["pattern"], fl + "m").search(text):  # saring cepat sebelum membaca baris demi baris
            continue
        for i, line in enumerate(lines):
            line = line[:MAX_LINE]
            if not pat.search(line) or (not rule.get("comments") and COMMENT.match(line)):
                continue
            if "unless" in rule and rx(rule["unless"], fl).search(line):
                continue
            if "unless_near" in rule:
                k = rule.get("near", 5)
                if rx(rule["unless_near"], fl).search("\n".join(lines[max(0, i - 2):i + k + 1])):
                    continue
            origin = None
            if "taint" in rule:
                if taint is None:
                    taint = taint_lines(lines, ext) or [frozenset()] * len(lines)
                origin = tainted_in(line, taint[i], ext) if ext in SOURCE or ext == "phtml" else None
                if rule["taint"] == "require" and not origin:
                    continue
            key = mask(line).strip()
            item = make(rule, rel, i + 1, line, counts.get(key, 0))
            if rule.get("taint") == "boost":
                if origin:
                    item.update(likelihood=5, status="FAIL", context=f"nilai {origin} berasal dari permintaan pengguna")
                else:
                    item["context"] = "asal variabel belum terlihat pada berkas ini"
            found.append(item)
            counts[key] = counts.get(key, 0) + 1
            if rule.get("once"):
                break
    ev = {}
    for name, d in evidence_defs.items():
        if applies(d, rel):
            m = rx(d["pattern"], d.get("flags", "")).search(text)
            if m:
                ev[name] = text.count("\n", 0, m.start()) + 1
    if ext not in ("css", "txt", "json") or env_like:
        doc = ext == "md"
        for c in controls:
            if "evidence" in c and (not doc or c["id"] in ("C1-13", "C1-17", "C1-19")):
                m = rx(c["evidence"], "im").search(text)
                if m:
                    ev[c["id"]] = text.count("\n", 0, m.start()) + 1
    return found, ev


def absent_findings(rules, tech, evidence):
    out = []
    for r in rules:
        if r.get("type") != "absent" or ("tech" in r and not set(r["tech"]) & set(tech)):
            continue
        if r.get("if_evidence") and not evidence.get(r["if_evidence"]):
            continue
        if not evidence.get(r["evidence"]):
            out.append(make(r, "(proyek)", 0, "", evidence="Tidak ditemukan pada seluruh berkas yang dipindai"))
    return out


def _proj(id, control, module, title, L, I, conf, cwe, owasp, desc, effect, rec, fix):
    return dict(id=id, control=control, module=module, title=title, likelihood=L, impact=I, confidence=conf, cwe=cwe,
                owasp=owasp, description=desc, effect=effect, recommendation=rec, fix=fix)


ENV_TRACKED = _proj("ENV-TRACKED", "C2-23", "level-2", "Berkas .env tercatat di Git", 4, 5, "high", "CWE-538", "A02:2025",
                    "git ls-files memuat berkas ini.", "Semua pembaca repositori memperoleh kredensial, termasuk dari riwayat lama.",
                    "Jalankan git rm --cached, tambahkan ke .gitignore, lalu ganti seluruh kredensial.", "env-secret")
ENV_NOIGNORE = _proj("ENV-NOT-IGNORED", "C2-24", "level-2", "Berkas .env belum dikecualikan dari Git", 3, 4, "medium", "CWE-538", "A02:2025",
                     "Ada .env tetapi .gitignore tidak menyebutnya.", "Kredensial mudah ikut ter-push.", "Tambahkan .env ke .gitignore sebelum commit pertama.", "env-secret")
ENV_WEBROOT = _proj("ENV-WEBROOT", "C1-16", "server", "Berkas .env dapat berada di webroot XAMPP", 3, 5, "low", "CWE-538", "A02:2025",
                    "Proyek berada di htdocs dan .htaccess akar tidak menolak akses .env.", "Kredensial dapat diunduh lewat http://host/proyek/.env.",
                    "Arahkan DocumentRoot ke folder public dan tolak berkas berawalan titik.", "server-hardening")
BACKUP_PUBLIC = _proj("BACKUP-EXPOSED", "C2-31", "server", "Berkas cadangan atau dump berada di folder web", 3, 4, "medium", "CWE-530", "A02:2025",
                      "Berkas cadangan ditemukan di lokasi yang dilayani server web.", "Isi basis data atau kode dapat diunduh.", "Pindahkan ke luar webroot.", "server-hardening")
LOCK_MISSING = _proj("DEP-NO-LOCK", "C2-25", "level-2", "Lock file dependency tidak ada", 2, 3, "medium", "CWE-1104", "A03:2025",
                     "Versi paket tidak terkunci.", "Versi berbeda atau bermasalah dapat terpasang tanpa disadari.",
                     "Commit lock file, lalu jalankan composer audit atau npm audit.", "lockfile")
PROJECT_RULES = [ENV_TRACKED, ENV_NOIGNORE, ENV_WEBROOT, BACKUP_PUBLIC, LOCK_MISSING]


def project_findings(root, files, tech):
    """Pemeriksaan pada tingkat struktur proyek, bukan isi baris."""
    out, names = [], set(files["text"] + files["other"] + files["locks"])
    envs = [f for f in files["text"] if re.match(r"\.env(\..+)?$", f.rsplit("/", 1)[-1]) and not re.search(r"example|sample|contoh", f)]
    tracked = git(root, "ls-files", "-z")
    tracked = set(tracked.split("\0")) if tracked is not None else set()
    ignore = read_text(root / ".gitignore") or ""
    for f in envs:
        if f in tracked:
            item = make(ENV_TRACKED, f, 0, "", evidence="tercatat pada git ls-files")
            if not re.search(r"(?m)^[ \t]*\w*(PASSWORD|SECRET|KEY|TOKEN)\w*[ \t]*=[ \t]*[\"']?[^\s\"'$]{4,}", read_text(root / f) or ""):
                item.update(status="NEEDS REVIEW", likelihood=2, impact=2, context="tidak terlihat nilai rahasia di dalamnya")
            out.append(item)
        elif not re.search(r"(?m)^\s*[/*]*\.env", ignore):
            out.append(make(ENV_NOIGNORE, f, 0, "", evidence=".gitignore tidak memuat .env"))
        ht = read_text(root / ".htaccess") or ""
        if "/" not in f and "xampp" in tech and not re.search(r"\.env|FilesMatch.*\\\.|\\\.\(", ht):
            out.append(make(ENV_WEBROOT, f, 0, "", evidence="proyek di htdocs tanpa aturan penolakan .env"))
    web_all = "php" in tech and "laravel" not in tech
    for f in sorted(names):
        if re.search(r"\.(sql|bak|old|zip|tar|gz|7z|rar|backup|swp)$", f, re.I):
            if re.match(r"(public|public_html|www|htdocs)/", f):
                out.append(make(BACKUP_PUBLIC, f, 0, "", evidence=f.rsplit("/", 1)[-1]))
            elif web_all:
                item = make(BACKUP_PUBLIC, f, 0, "", evidence=f.rsplit("/", 1)[-1])
                item.update(status="NEEDS REVIEW", likelihood=2)
                out.append(item)
    for manifest, locks in (("composer.json", {"composer.lock"}), ("package.json", {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"})):
        for f in files["text"]:
            if f.rsplit("/", 1)[-1] == manifest:
                base = f[:-len(manifest)]
                if not {base + l for l in locks} & names:
                    out.append(make(LOCK_MISSING, f, 0, "", evidence="tidak ada " + " / ".join(sorted(locks))))
    return out


def dedupe(findings):
    """Satu masalah pada baris dan kontrol yang sama cukup dilaporkan sekali, dengan skor tertinggi."""
    best = {}
    for f in findings:
        key = (f["file"], f["line"], f["control"]) if f["line"] else (f["file"], f["rule"], f["evidence"])
        old = best.get(key)
        if old is None or f["likelihood"] * f["impact"] > old["likelihood"] * old["impact"]:
            best[key] = f
    return sorted(best.values(), key=lambda f: (f["file"], f["line"], f["rule"]))
