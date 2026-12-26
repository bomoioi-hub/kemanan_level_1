"""Pembuat laporan. Satu susunan blok dirender ke Markdown, HTML, DOCX, dan PDF; data mentah ke JSON."""
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from .audit_runner import scoped_findings
from .common import SKILL_ROOT, STATUSES, AsasError, load_json, mask, read_text, save_json
from .incremental_audit import Store
from .risk_engine import RiskEngine

METHOD = {"static": "analisis statis", "tool": "pemindai pihak ketiga", "manual": "tinjauan AI/manusia", "dynamic": "pengujian aktual"}


BULAN = "Januari Februari Maret April Mei Juni Juli Agustus September Oktober November Desember".split()


def tanggal(iso):
    y, m, d = iso[:10].split("-")
    return f"{int(d)} {BULAN[int(m) - 1]} {y} pukul {iso[11:16]} (UTC{iso[19:]})"


def location(f):
    return f["file"] + (f":{f['line']}" if f.get("line") else "")


def group(findings):
    """Satu baris per masalah agar temuan berulang tidak menghabiskan token."""
    out = {}
    for f in findings:
        out.setdefault((f["rule"] if f["method"] != "tool" else "tool", f["title"], f["score"], f["status"]), []).append(f)
    return list(out.values())


def recommendations(findings, limit=None):
    seen = []
    for g in group(findings):
        text = f"{g[0]['recommendation']} ({', '.join(f['id'] for f in g[:4])}{', ...' if len(g) > 4 else ''})"
        if text not in seen:
            seen.append(text)
    return seen[:limit] if limit else seen


def fix_detail(root, f):
    """Isi SECURITY FIX. Hanya membaca; tidak pernah mengubah kode proyek."""
    fixes = load_json(SKILL_ROOT / "config" / "fixes.json")
    t = fixes.get(f.get("fix") or "", {})
    before = f["evidence"]
    if f.get("line"):
        lines = (read_text(Path(root) / f["file"]) or "").splitlines()
        a = max(0, f["line"] - 3)
        before = "\n".join(f"{i + 1:>4}{'>' if i + 1 == f['line'] else ' '} {mask(lines[i])[:200]}" for i in range(a, min(len(lines), f["line"] + 2))) or before
    return {"cause": t.get("cause") or f["description"], "before": before, "after": t.get("after", "Belum ada templat. Susun perbaikan dari rekomendasi di atas."),
            "change_impact": t.get("change_impact", "Perlu dinilai per kasus."), "regression": t.get("regression", "Perlu dinilai per kasus."),
            "test": t.get("test", "Buat uji yang gagal sebelum perbaikan dan lulus sesudahnya.")}


def build_sections(root, s, full):
    findings = scoped_findings(root, s["scope"])
    fixed = scoped_findings(root, s["scope"], {"FIXED"})
    total = max(1, s["open"])
    labels = RiskEngine().labels()
    methods = sorted({f["method"] for f in findings})
    sec = {}
    sec["JUDUL"] = [("p", f"Aplikasi: {s['application']}. Dibuat dengan AI Security Audit Skill (ASAS).")]
    ident = [["Aplikasi", s["application"]], ["Teknologi", s["framework"]], ["Perintah", s["command"]], ["Mode", s["mode"].upper()],
             ["Status", f"{s['state']}, cakupan kontrol {s['coverage']}%"]]
    sec["IDENTITAS"] = [("table", ["Butir", "Keterangan"], ident if full else ident + [["Tanggal", tanggal(s["date"])]])]
    sec["TANGGAL"] = [("p", tanggal(s["date"]))]
    sec["LINGKUP"] = [("p", f"Modul aktif: {', '.join(s['modules'])}."), ("p", f"Berkas dibaca pada audit ini: {s['scanned']} dari {s['total_files']} berkas teks ({s['kind']}{', ' + s['reason'] if s['reason'] else ''}).")]
    if s["excluded"]:
        sec["LINGKUP"].append(("p", "Dikecualikan atas permintaan: " + ", ".join(s["excluded"]) + "."))
    sec["METODOLOGI"] = [("p", "Pemeriksaan utama adalah analisis statis dengan aturan lokal. Skor risiko dihitung sebagai Likelihood x Impact (skala 1-5) menurut kebijakan internal ASAS dan bukan skor CVSS."),
                         ("p", "Sumber temuan pada laporan ini: " + (", ".join(METHOD[m] for m in methods) or "tidak ada temuan terbuka") + ".")]
    sec["TEKNOLOGI"] = [("table", ["Teknologi", "Dasar deteksi"], [[k, v] for k, v in s["technologies"].items() if k != "web"])]
    high = s["counts"]["High"] + s["counts"]["Critical"]
    sec["RINGKASAN"] = [("p", f"Terdapat {s['open']} temuan terbuka, {high} di antaranya berisiko Tinggi atau Kritis. {s['verified']} temuan telah diverifikasi dan {s['fixed']} telah diperbaiki."),
                        ("p", f"Sebanyak {s['needs_review']} kontrol masih perlu ditinjau dan {s['not_tested']} belum diuji, sehingga angka di atas belum menggambarkan seluruh risiko aplikasi." if s["state"] == "Partial" else "Seluruh kontrol dalam cakupan telah dinilai.")]
    st = {x: sum(c["status"] == x for c in s["controls"]) for x in STATUSES}
    sec["CAKUPAN"] = [("table", ["Status kontrol", "Jumlah"], [[k, str(v)] for k, v in st.items() if v])]
    if full:
        sec["CAKUPAN"].append(("table", ["Kontrol", "Pemeriksaan", "Status", "Dasar"],
                               [[c["id"], c["title"], c["status"], ", ".join(c.get("findings", [])) or c.get("note") or ", ".join(c["pointers"][:2]) or "-"] for c in s["controls"]]))
    sec["DISTRIBUSI"] = [("table", ["Tingkat", "Jumlah", "Porsi"], [[f"{lv} {lab}", str(s["counts"][en]), f"{round(100 * s['counts'][en] / total)}%"] for lv, lab, en in labels])]
    if full:
        rows = [[f["id"], f"{f['risk']} ({f['score']})", location(f), f["title"], f["priority"], f["status"]] for f in findings]
    else:
        rows = [[g[0]["id"], f"{g[0]['risk']} ({g[0]['score']})", location(g[0]) + (f" (+{len(g) - 1} lokasi)" if len(g) > 1 else ""), g[0]["title"], g[0]["priority"], g[0]["status"]] for g in group(findings)]
    sec["TEMUAN"] = [("table", ["ID", "Risiko", "Lokasi", "Masalah", "Prioritas", "Status"], rows)] if rows else [("p", "Tidak ada temuan terbuka.")]
    if s["outside"]["total"]:
        sec["TEMUAN"].append(("p", f"Di luar cakupan perintah ini masih ada {s['outside']['total']} temuan terbuka, {s['outside']['tinggi_kritis']} berisiko Tinggi atau Kritis."))
    det = []
    for f in findings if full else []:
        det += [("h3", f"{f['id']} {f['title']}"),
                ("table", ["Butir", "Isi"], [["Lokasi", location(f)], ["Modul / kontrol", f"{f['module']} / {f['control']}"],
                                             ["Skor", f"{f['likelihood']} x {f['impact']} = {f['score']} ({f['risk']})"], ["Dasar penilaian", f["basis"]],
                                             ["Status", f"{f['status']}, sumber: {METHOD[f['method']]}"], ["Deskripsi", f["description"]], ["Dampak", f["effect"]],
                                             ["Rekomendasi", f["recommendation"]], ["Referensi", ", ".join(f["refs"]) or "-"]] + ([["Catatan", f["note"]]] if f.get("note") else [])),
                ("code", f["evidence"])]
    sec["DETAIL"] = det or [("p", "Tidak ada temuan terbuka.")]
    sec["REKOMENDASI"] = [("ol", recommendations(findings, None if full else 10))] if findings else [("p", "Tidak ada.")]
    pr = {}
    for f in findings:
        pr.setdefault(f["priority"], []).append(f["id"])
    sec["PRIORITAS"] = [("table", ["Prioritas", "Temuan"], [[k, ", ".join(v)] for k, v in sorted(pr.items())])] if pr else [("p", "Tidak ada.")]
    x = s["stats"]
    first = len(Store(root).load("audit-history", [])) <= 1
    sec["RECHECK"] = [("p", "Ini audit pertama, sehingga belum ada pembanding.")] if first else [("p", f"Dibanding audit sebelumnya: {x['baru']} baru, {x['diperbaiki']} tidak lagi terdeteksi, {x['muncul_kembali']} muncul kembali.")]
    if fixed:
        sec["RECHECK"].append(("table", ["ID", "Masalah", "Lokasi", "Catatan"], [[f["id"], f["title"], location(f), f.get("note", "")] for f in fixed]))
    lim = ["Analisis statis tidak membuktikan bahwa kelemahan dapat dieksploitasi, dan tidak adanya temuan bukan bukti aplikasi aman.",
           f"{s['not_tested']} kontrol belum diuji dan {s['needs_review']} kontrol memerlukan tinjauan konteks."]
    if not any(f["method"] == "dynamic" for f in findings) and not any(c.get("method") == "dynamic" for c in s["controls"]):
        lim.append("Tidak ada pengujian dinamis yang dijalankan.")
    if not any(c["id"] == "C2-25" and c.get("method") == "tool" for c in s["controls"]) and not any(f["method"] == "tool" and f["control"] == "C2-25" for f in findings):
        lim.append("Kerentanan versi dependency belum diperiksa terhadap basis data advisory.")
    if s["skipped_large"] or s["unread"]:
        lim.append(f"{len(s['skipped_large']) + len(s['unread'])} berkas tidak dibaca karena terlalu besar atau tidak dapat dibuka.")
    if s["partial"]:
        lim.append("Hanya perubahan Git yang diperiksa; belum pernah ada audit penuh.")
    sec["KETERBATASAN"] = [("ul", lim)]
    top = findings[0] if findings else None
    sec["KESIMPULAN"] = [("p", f"Perbaikan sebaiknya dimulai dari {top['id']} ({top['title']}, {top['risk']}). Jalankan SECURITY RECHECK setelah perbaikan untuk memperbarui status." if top else
                          "Tidak ada temuan terbuka pada cakupan ini. Tinjau kontrol yang belum diuji sebelum menyimpulkan aplikasi aman.")]
    return sec


def build_blocks(root, s, full):
    """Templat Markdown menentukan urutan dan judul bagian untuk semua format."""
    sec = build_sections(root, s, full)
    tpl = read_text(SKILL_ROOT / "templates" / ("report-full.md" if full else "report-compact.md"))
    blocks = []
    for line in tpl.splitlines():
        m = re.match(r"^\{\{(\w+)\}\}$", line.strip())
        if m:
            if m.group(1) not in sec:
                raise AsasError(f"Penanda templat tidak dikenal: {m.group(1)}")
            blocks += sec[m.group(1)]
        elif line.startswith("#"):
            n = len(line) - len(line.lstrip("#"))
            blocks.append((f"h{n}", line[n:].strip()))
        elif line.strip():
            blocks.append(("p", line.strip()))
    return blocks


def _md(t):
    return re.sub(r"([|<>])", lambda m: {"|": "\\|", "<": "&lt;", ">": "&gt;"}[m.group(1)], str(t)).replace("\n", " ")


def to_markdown(blocks):
    out = []
    for b in blocks:
        if b[0][0] == "h":
            out.append("#" * int(b[0][1]) + " " + _md(b[1]))
        elif b[0] == "p":
            out.append(_md(b[1]))
        elif b[0] in ("ul", "ol"):
            out.append("\n".join((f"{i}. " if b[0] == "ol" else "- ") + _md(t) for i, t in enumerate(b[1], 1)))
        elif b[0] == "code":
            fence = "`" * max(3, 1 + max((len(x) for x in re.findall(r"`+", b[1])), default=0))
            out.append(f"{fence}text\n{b[1]}\n{fence}")
        else:
            out.append("\n".join(["| " + " | ".join(b[1]) + " |", "|" + "---|" * len(b[1])] + ["| " + " | ".join(_md(c) for c in r) + " |" for r in b[2]]))
    return "\n\n".join(out) + "\n"


def to_html(blocks, title):
    e, out = html.escape, []
    for b in blocks:
        if b[0][0] == "h":
            out.append(f"<{b[0]}>{e(b[1])}</{b[0]}>")
        elif b[0] == "p":
            out.append(f"<p>{e(b[1])}</p>")
        elif b[0] in ("ul", "ol"):
            out.append(f"<{b[0]}>" + "".join(f"<li>{e(t)}</li>" for t in b[1]) + f"</{b[0]}>")
        elif b[0] == "code":
            out.append(f"<pre>{e(b[1])}</pre>")
        else:
            out.append('<div class="wrap"><table><thead><tr>' + "".join(f"<th>{e(h)}</th>" for h in b[1]) + "</tr></thead><tbody>" +
                       "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in b[2]) + "</tbody></table></div>")
    tpl = read_text(SKILL_ROOT / "templates" / "report.html")
    return tpl.replace("{{TITLE}}", e(title)).replace("{{BODY}}", "\n".join(out))


def to_docx(blocks, path):
    """DOCX minimal dengan pustaka standar."""
    clean = lambda t: escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", str(t)))
    run = lambda t, pr="": f'<w:r>{"<w:rPr>" + pr + "</w:rPr>" if pr else ""}<w:t xml:space="preserve">{clean(t)}</w:t></w:r>'
    para = lambda t, style="", pr="": f'<w:p>{f"<w:pPr><w:pStyle w:val={chr(34)}{style}{chr(34)}/></w:pPr>" if style else ""}{run(t, pr)}</w:p>'
    body, width = [], 9638
    for b in blocks:
        if b[0][0] == "h":
            body.append(para(b[1], "Heading" + b[0][1]))
        elif b[0] == "p":
            body.append(para(b[1]))
        elif b[0] in ("ul", "ol"):
            body += [para((f"{i}. " if b[0] == "ol" else "\u2022 ") + t, "Daftar") for i, t in enumerate(b[1], 1)]
        elif b[0] == "code":
            body += [para(t, "Kode") for t in b[1].splitlines() or [""]]
        else:
            n = len(b[1])
            w = {2: [2700, 6938], 3: [4000, 2800, 2838], 4: [1400, 3400, 1800, 3038], 6: [1150, 1350, 2600, 2438, 950, 1150]}.get(n, [width // n] * n)
            cell = lambda t, i, h=False: (f'<w:tc><w:tcPr><w:tcW w:w="{w[i]}" w:type="dxa"/>' + ('<w:shd w:val="clear" w:color="auto" w:fill="E8EDF2"/>' if h else "") +
                                          "</w:tcPr>" + para(t, "Sel", "<w:b/>" if h else "") + "</w:tc>")
            body.append(f'<w:tbl><w:tblPr><w:tblStyle w:val="Kisi"/><w:tblW w:w="{width}" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>' +
                        "".join(f'<w:gridCol w:w="{x}"/>' for x in w) + "</w:tblGrid><w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>" +
                        "".join(cell(t, i, True) for i, t in enumerate(b[1])) + "</w:tr>" +
                        "".join("<w:tr><w:trPr><w:cantSplit/></w:trPr>" + "".join(cell(t, i) for i, t in enumerate(r)) + "</w:tr>" for r in b[2]) + "</w:tbl><w:p/>")
    ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    st = lambda i, name, ppr, rpr, base="Normal": (f'<w:style w:type="paragraph" w:styleId="{i}"><w:name w:val="{name}"/>' + (f'<w:basedOn w:val="{base}"/>' if base else "") +
                                                  f"<w:pPr>{ppr}</w:pPr><w:rPr>{rpr}</w:rPr></w:style>")
    styles = (f'{head}<w:styles {ns}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/><w:lang w:val="id-ID"/></w:rPr></w:rPrDefault></w:docDefaults>' +
              st("Normal", "Normal", '<w:spacing w:after="120"/>', "", "").replace("<w:style ", '<w:style w:default="1" ') +
              st("Heading1", "heading 1", '<w:keepNext/><w:spacing w:before="0" w:after="200"/><w:outlineLvl w:val="0"/>', '<w:b/><w:sz w:val="36"/>') +
              st("Heading2", "heading 2", '<w:keepNext/><w:spacing w:before="320" w:after="120"/><w:outlineLvl w:val="1"/>', '<w:b/><w:sz w:val="27"/>') +
              st("Heading3", "heading 3", '<w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="2"/>', '<w:b/><w:sz w:val="23"/>') +
              st("Daftar", "Daftar ASAS", '<w:spacing w:after="60"/><w:ind w:left="360" w:hanging="360"/>', "") +
              st("Sel", "Sel ASAS", '<w:spacing w:before="30" w:after="30"/>', '<w:sz w:val="19"/>') +
              st("Kode", "Kode ASAS", '<w:shd w:val="clear" w:color="auto" w:fill="F3F5F7"/><w:spacing w:after="0"/>', '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="18"/>') +
              '<w:style w:type="table" w:styleId="Kisi"><w:name w:val="Kisi ASAS"/><w:tblPr><w:tblBorders>' +
              "".join(f'<w:{x} w:val="single" w:sz="4" w:space="0" w:color="C5CED8"/>' for x in ("top", "left", "bottom", "right", "insideH", "insideV")) + "</w:tblBorders></w:tblPr></w:style></w:styles>")
    doc = (f'{head}<w:document {ns}><w:body>{"".join(body)}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr></w:body></w:document>')
    ct = (f'{head}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>')
    rel = f'{head}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", f'{rel}<Relationship Id="rId1" Type="{base}officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", doc)
        z.writestr("word/styles.xml", styles)
        z.writestr("word/_rels/document.xml.rels", f'{rel}<Relationship Id="rId1" Type="{base}styles" Target="styles.xml"/></Relationships>')


def find_browser():
    for name in ("msedge", "google-chrome", "chrome", "chromium", "chromium-browser", "microsoft-edge"):
        if shutil.which(name):
            return shutil.which(name)
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        for tail in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            p = Path(os.environ.get(env, "")) / tail
            if os.environ.get(env) and p.is_file():
                return str(p)
    return None


def to_pdf(html_path, pdf_path):
    """Cetak HTML ke PDF dengan Edge atau Chrome yang sudah terpasang."""
    exe = find_browser()
    if not exe:
        raise AsasError("PDF memerlukan Edge atau Chrome. Buka laporan HTML lalu pilih Cetak > Simpan sebagai PDF.")
    pdf_path.unlink(missing_ok=True)
    # peramban di Windows kadang masih mengunci profil sesaat setelah selesai
    opts = {"ignore_cleanup_errors": True} if sys.version_info >= (3, 10) else {}
    with tempfile.TemporaryDirectory(**opts) as tmp:
        cmd = [exe, "--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp}", "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}", html_path.as_uri()]
        try:
            subprocess.run(cmd, capture_output=True, timeout=90)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if not pdf_path.is_file() or not pdf_path.read_bytes().startswith(b"%PDF"):
        raise AsasError("Peramban gagal membuat PDF. Buka laporan HTML lalu pilih Cetak > Simpan sebagai PDF.")


def dashboard(root, s):
    keep = {k: s[k] for k in ("application", "framework", "date", "command", "mode", "kind", "scanned", "total_files", "modules", "counts", "open", "verified", "fixed", "dismissed", "not_tested", "needs_review", "coverage", "state", "outside")}
    keep["findings"] = [{k: f[k] for k in ("id", "title", "file", "line", "risk", "level", "score", "priority", "status", "recommendation")} for f in scoped_findings(root, s["scope"])]
    keep["history"] = [{k: h[k] for k in ("date", "command", "counts", "stats")} for h in Store(root).load("audit-history", [])[-10:]]
    data = json.dumps(keep, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", " ").replace("\u2029", " ")
    page = read_text(SKILL_ROOT / "dashboard" / "index.html")
    return page.replace('<script id="asas-data" type="application/json">null</script>', f'<script id="asas-data" type="application/json">{data}</script>'), keep


def write_reports(root, s, full=False, formats=("md",)):
    store = Store(root)
    folder = store.dir / "reports"
    if folder.is_symlink():
        raise AsasError(".audit/reports adalah symlink.")
    folder.mkdir(parents=True, exist_ok=True)
    kind = "full" if full else "compact"
    blocks, title = build_blocks(root, s, full), f"Laporan Audit Keamanan - {s['application']}"
    made, warn = [], []
    for fmt in formats:
        path = folder / f"laporan-{kind}.{fmt}"
        if fmt == "md":
            path.write_text(to_markdown(blocks), encoding="utf-8")
        elif fmt == "json":
            save_json(path, {"summary": s, "findings": scoped_findings(root, s["scope"]), "fixed": scoped_findings(root, s["scope"], {"FIXED"})})
        elif fmt == "html":
            path.write_text(to_html(blocks, title), encoding="utf-8")
        elif fmt == "docx":
            to_docx(blocks, path)
        elif fmt == "pdf":
            src = folder / f"laporan-{kind}.html"
            src.write_text(to_html(blocks, title), encoding="utf-8")
            try:
                to_pdf(src.resolve(), path.resolve())
            except AsasError as exc:
                warn.append(str(exc))
                continue
        elif fmt == "dashboard":
            path = folder / "dashboard.html"
            page, data = dashboard(root, s)
            path.write_text(page, encoding="utf-8")
            save_json(folder / "dashboard.json", data)
        else:
            raise AsasError("Format laporan: md, json, html, docx, pdf, dashboard")
        made.append(path.relative_to(store.root).as_posix())
    return made, warn
