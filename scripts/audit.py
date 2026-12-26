#!/usr/bin/env python3
"""AI Security Audit Skill (ASAS) - antarmuka baris perintah.

Contoh:
  python scripts/audit.py AUDIT SECURITY --path C:/xampp/htdocs/proyek
  python scripts/audit.py SECURITY FIX DB-001 --path .
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import __version__, audit_runner as ar, external_tools as et, report_generator as rg  # noqa: E402
from core.common import AsasError, load_config, load_json  # noqa: E402
from core.incremental_audit import Store  # noqa: E402
from core.risk_engine import RiskEngine  # noqa: E402

HELP = """ASAS {v} - perintah utama
AUDIT SECURITY              level 1-2 dan modul relevan (bawaan)
AUDIT LEVEL 1 | 2 | 1-2     menurut tingkat pemeriksaan
AUDIT FULL                  seluruh modul, semua berkas dibaca ulang
AUDIT GPS | CAMERA | ATTENDANCE | API | DATABASE | AUTH | PRIVACY | LARAVEL | XAMPP
AUDIT CHANGES [--since REF] hanya berkas yang berubah
SECURITY REPORT [FULL]      laporan: --format md,json,html,docx,pdf,dashboard
SECURITY REVIEW [MODUL]     kontrol yang perlu ditinjau beserta penunjuk baris
SECURITY FIX [ID]           rincian perbaikan (tidak mengubah kode)
SECURITY RECHECK            periksa ulang dan bandingkan
SECURITY STATUS             ringkasan terakhir
SECURITY MARK ID STATUS --note "alasan" [--likelihood N --impact N]
SECURITY CONTROL ID STATUS --note "alasan" --file berkas
SECURITY ADD berkas.json    catat temuan hasil tinjauan
SECURITY TOOLS [nama --allow-tools]
SECURITY DYNAMIC URL --authorized
SECURITY CLEAR --yes        hapus riwayat audit
Pilihan: --path FOLDER --mode eco|standard|deep --exclude POLA --fail-on low|medium|high|critical"""


def show(root, s, cfg):
    mode = s["mode"]
    findings = ar.scoped_findings(root, s["scope"])
    groups = rg.group(findings)
    c = s["counts"]
    p = print
    p("SECURITY AUDIT RESULT\n")
    p(f"Application : {s['application']}")
    p(f"Framework   : {s['framework']}")
    p(f"Audit Mode  : {mode.upper()}, {s['kind']}{' (' + s['reason'] + ')' if s['reason'] else ''}, {s['scanned']}/{s['total_files']} berkas dibaca")
    p(f"Scope       : {s['command']} | {', '.join(s['modules'])}\n")
    if not s["modules"]:
        p("Catatan     : modul ini tidak relevan karena teknologinya tidak terdeteksi pada proyek.\n")
    p("RISK SUMMARY")
    for _, _, en in RiskEngine().labels():
        p(f"{en:<12}: {c[en]}")
    p(f"{'Not Tested':<12}: {s['not_tested']} kontrol, {s['needs_review']} perlu tinjauan\n")
    p("FINDINGS")
    if groups:
        p("ID | Risk | File | Issue | Priority | Status")
        limit = cfg["eco_rows"] if mode == "eco" else cfg["standard_rows"] if mode == "standard" else len(groups)
        # temuan Tinggi dan Kritis selalu ditampilkan, berapa pun batas barisnya
        shown = [g for i, g in enumerate(groups) if i < limit or g[0]["level"] >= 4]
        split = False
        for n, g in enumerate(shown):
            f = g[0]
            if n == 0 and f["level"] >= 3:
                p("-- risiko level 3-5")
            if f["level"] < 3 and not split:
                p("-- risiko level 1-2")
                split = True
            extra = f" (+{len(g) - 1} lokasi: {', '.join(x['id'] for x in g[1:4])}{', ...' if len(g) > 4 else ''})" if len(g) > 1 else ""
            p(f"{f['id']} | {f['risk']} {f['score']} | {rg.location(f)}{extra} | {f['title']} | {f['priority']} | {f['status']}")
        if len(shown) < len(groups):
            p(f"... {len(groups) - len(shown)} jenis temuan lain berisiko lebih rendah ada di .audit/findings.json (SECURITY REPORT)")
    else:
        p("Tidak ada temuan terbuka pada cakupan ini.")
    if s["outside"]["total"]:
        p(f"Di luar cakupan: {s['outside']['total']} temuan terbuka, {s['outside']['tinggi_kritis']} Tinggi/Kritis. Lihat dengan AUDIT SECURITY.")
    p("\nRECOMMENDATIONS")
    recs = rg.recommendations(findings, 3 if mode == "eco" else 8 if mode == "standard" else None)
    for i, r in enumerate(recs or ["Tinjau kontrol yang belum diuji dengan SECURITY REVIEW."], 1):
        p(f"{i}. {r}")
    x = s["stats"]
    if x["diperbaiki"] or x["muncul_kembali"] or s["kind"] != "penuh":
        p(f"\nPERUBAHAN: {x['baru']} baru, {x['diperbaiki']} tidak lagi terdeteksi, {x['muncul_kembali']} muncul kembali")
    if s["locks_changed"]:
        p(f"Dependency berubah: {', '.join(s['locks_changed'])}. Pertimbangkan SECURITY TOOLS.")
    for r in s["related"][:20 if mode != "eco" else 8]:
        p(f"Terkait perubahan: {r['file']} (memakai {r['karena']})")
    if s["skipped_large"] or s["unread"]:
        p(f"Tidak dibaca: {', '.join((s['skipped_large'] + s['unread'])[:5])} ({len(s['skipped_large'] + s['unread'])} berkas)")
    p("\nSTATUS")
    p(f"Audit {s['state']} | cakupan kontrol {s['coverage']}% | sumber: analisis statis lokal, belum diverifikasi kecuali berstatus VERIFIED")
    if s["module_files"]:
        p("Panduan verifikasi: " + ", ".join(s["module_files"]))


def show_review(root, topic):
    s = ar.last_summary(root)
    rows = [c for c in ar.last_summary(root, topic or s["scope"])["controls"] if c["status"] in ("NEEDS REVIEW", "NOT TESTED")]
    ar.last_summary(root, s["scope"])
    print("Kontrol | Status | Pemeriksaan | Mulai baca dari")
    for c in rows:
        print(f"{c['id']} | {c['status']} | {c['title']} | {', '.join(c.get('findings', []) or c['pointers'][:3]) or 'tidak ada penunjuk'}")
    print(f"{len(rows)} kontrol. Catat hasil dengan SECURITY CONTROL atau SECURITY ADD.")


def show_fix(root, fid):
    s = ar.last_summary(root)
    items = ar.scoped_findings(root, "FULL")
    if fid:
        items = [f for f in items if f["id"] == fid.upper()]
        if not items:
            raise AsasError(f"Temuan {fid} tidak ada atau sudah ditutup.")
    else:
        items = [g[0] for g in rg.group(items)][:3]
    for f in items:
        d = rg.fix_detail(root, f)
        print(f"=== {f['id']} {f['title']} [{f['risk']} {f['score']}, {f['status']}]\nLokasi: {rg.location(f)}\nPenyebab: {d['cause']}\nRekomendasi: {f['recommendation']}")
        print(f"\nSEBELUM\n{d['before']}\n\nSESUDAH (contoh, sesuaikan dengan kode)\n{d['after']}\n\nDampak perubahan: {d['change_impact']}\nRisiko regresi: {d['regression']}\n\nUJI\n{d['test']}\n")
    print("Kode proyek belum diubah. Terapkan hanya setelah disetujui, lalu jalankan SECURITY RECHECK." if items else f"Tidak ada temuan terbuka pada {s['application']}.")


def scope_from(words):
    text = " ".join(words).upper()
    text = re.sub(r"\s*[-\u2013]\s*", "-", text) or "SECURITY"
    alias = {"KAMERA": "CAMERA", "ABSENSI": "ATTENDANCE", "SERVER": "XAMPP", "LEVEL": "LEVEL 1-2", "PRIVASI": "PRIVACY", "LEVEL 1 2": "LEVEL 1-2"}
    text = alias.get(text, text)
    if text not in ar.SCOPES:
        raise AsasError(f"Perintah tidak dikenal: AUDIT {text}. Lihat SECURITY HELP.")
    return text


def parse():
    ap = argparse.ArgumentParser(description="AI Security Audit Skill", epilog="Jalankan SECURITY HELP untuk daftar perintah.")
    ap.add_argument("words", nargs="*", help="perintah, misalnya: AUDIT SECURITY")
    ap.add_argument("--path", default=".", help="folder proyek")
    ap.add_argument("--mode", choices=["eco", "standard", "deep"])
    ap.add_argument("--config", help="berkas JSON untuk menimpa config/audit-config.json")
    ap.add_argument("--exclude", action="append", default=[], help="pola yang dikecualikan, boleh diulang")
    ap.add_argument("--since", help="referensi Git pembanding untuk AUDIT CHANGES")
    ap.add_argument("--format", default="md", help="md,json,html,docx,pdf,dashboard")
    ap.add_argument("--note", default="")
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--likelihood", type=int)
    ap.add_argument("--impact", type=int)
    ap.add_argument("--allow-tools", action="store_true", help="izinkan menjalankan pemindai yang sudah terpasang")
    ap.add_argument("--authorized", action="store_true", help="nyatakan izin pengujian dinamis")
    ap.add_argument("--yes", action="store_true", help="konfirmasi penghapusan riwayat")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="kode keluar 1 bila ada temuan setingkat ini atau lebih")
    ap.add_argument("--json", action="store_true", help="cetak ringkasan sebagai JSON")
    ap.add_argument("--version", action="version", version=__version__)
    return ap.parse_args()


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    a = parse()
    words = [w for arg in a.words for w in arg.split()] if len(a.words) == 1 else list(a.words)
    words = words or ["AUDIT", "SECURITY"]
    head, rest = words[0].upper(), words[1:]
    cfg, root = load_config(a.config), Path(a.path).resolve()
    if head == "AUDIT":
        mode = a.mode or cfg["default_mode"]
        s = ar.run_audit(root, scope_from(rest), cfg, mode, a.since, a.exclude)
        return finish(root, s, cfg, a)
    if head != "SECURITY":
        raise AsasError("Perintah diawali AUDIT atau SECURITY. Lihat SECURITY HELP.")
    sub, args = (rest[0].upper() if rest else "HELP"), rest[1:]
    if sub == "HELP":
        print(HELP.format(v=__version__))
    elif sub == "RECHECK":
        prev = ar.last_summary(root)
        scope = "SECURITY" if prev["scope"] == "CHANGES" else prev["scope"]
        s = ar.run_audit(root, scope, cfg, a.mode or prev["mode"], None, a.exclude or prev["excluded"])
        for f in ar.scoped_findings(root, scope, {"FIXED"}):
            if f.get("fixed_at") == s["date"]:
                print(f"FIXED {f['id']} | {rg.location(f)} | {f['title']} | {f['note']}")
        return finish(root, s, cfg, a)
    elif sub == "STATUS":
        s = ar.last_summary(root)
        print(json.dumps({k: s[k] for k in ("application", "date", "command", "state", "coverage", "counts", "open", "verified", "fixed", "dismissed", "not_tested", "needs_review")}, ensure_ascii=False, indent=1))
    elif sub == "REPORT":
        full = bool(args) and args[0].upper() == "FULL"
        made, warn = rg.write_reports(root, ar.last_summary(root), full, [x.strip().lower() for x in a.format.split(",") if x.strip()])
        print("Laporan dibuat:\n" + "\n".join(made))
        for w in warn:
            print("Peringatan: " + w)
        return 1 if warn and not made else 0
    elif sub == "REVIEW":
        show_review(root, scope_from(args) if args else None)
    elif sub == "FIX":
        show_fix(root, args[0] if args else None)
    elif sub == "MARK" and len(args) >= 2:
        f = ar.mark(root, args[0], " ".join(args[1:]).upper(), a.note, a.likelihood, a.impact)
        print(f"{f['id']} -> {f['status']} ({f['risk']} {f['score']})")
        ar.last_summary(root)
    elif sub == "CONTROL" and len(args) >= 2:
        ar.set_control(root, args[0].upper(), " ".join(args[1:]).upper(), a.note, a.file)
        print(f"{args[0].upper()} dicatat. Cakupan kontrol kini {ar.last_summary(root)['coverage']}%")
    elif sub == "ADD" and args:
        data = json.load(sys.stdin) if args[0] == "-" else load_json(" ".join(args))
        for item in data if isinstance(data, list) else [data]:
            f = ar.add_finding(root, {k: v for k, v in item.items() if k != "rule"})
            print(f"{f['id']} dicatat | {f['risk']} {f['score']} | {rg.location(f)}")
        ar.last_summary(root)
    elif sub == "TOOLS":
        if not args:
            print("Alat | Terpasang | Menghubungi jaringan | Integrasi")
            for n, ok, net, kind in et.available():
                print(f"{n} | {'ya' if ok else 'tidak'} | {net} | {kind}")
        for name in args:
            ar.last_summary(root)
            print(f"{name}: {et.run_tool(root, name.lower(), a.allow_tools)} temuan")
            ar.last_summary(root)
    elif sub == "DYNAMIC" and args:
        where, rows = ar.dynamic_check(root, args[0], cfg, a.authorized)
        print("Pengujian aktual: " + where)
        for k, v in rows:
            print(f"- {k}: {v}")
        ar.last_summary(root)
    elif sub == "CLEAR":
        if not a.yes:
            raise AsasError("Riwayat audit akan dihapus permanen. Ulangi dengan --yes bila yakin.")
        print("Riwayat audit dihapus." if Store(root).clear() else "Tidak ada riwayat audit.")
    else:
        raise AsasError(f"Perintah tidak lengkap atau tidak dikenal: {' '.join(words)}. Lihat SECURITY HELP.")
    return 0


def finish(root, s, cfg, a):
    if a.json:
        print(json.dumps(s, ensure_ascii=False, indent=1))
    else:
        show(root, s, cfg)
    if a.fail_on:
        need = {"low": 2, "medium": 3, "high": 4, "critical": 5}[a.fail_on]
        if any(f["level"] >= need for f in ar.scoped_findings(root, s["scope"])):
            return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AsasError as exc:
        print(f"ASAS: {exc}", file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError) as exc:
        print(f"ASAS: kesalahan {exc.__class__.__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
