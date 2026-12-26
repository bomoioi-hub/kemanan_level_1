import hashlib
import http.server
import json
import threading
import unittest
import zipfile
from unittest import mock

from tests.helpers import FAKE_GITHUB, REPO, ProjectCase
from core import audit_runner as ar
from core import external_tools as et
from core import report_generator as rg
from core.common import AsasError, load_config
from core.incremental_audit import Store

RENTAN = "<?php\n$q = $db->query(\"SELECT * FROM t WHERE id=\" . $_GET['id']);\n"
AMAN = "<?php\n$q = $db->prepare('SELECT * FROM t WHERE id = ?');\n"


def snapshot(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file() and ".audit" not in p.parts}


class IncrementalTest(ProjectCase):
    def test_hanya_berkas_berubah_dibaca(self):
        self.write("a.php", RENTAN)
        for i in range(12):
            self.write(f"b{i}.php", "<?php\n")
        self.assertEqual(self.audit()["scanned"], 13)
        s = self.audit()
        self.assertEqual((s["kind"], s["scanned"]), ("inkremental", 0))
        self.write("b1.php", "<?php echo 1;")
        self.assertEqual(self.audit()["scanned"], 1)
        self.assertEqual(len(self.findings("PHP-SQLI-INPUT")), 1)

    def test_diperbaiki_lalu_muncul_kembali(self):
        self.write("a.php", RENTAN)
        self.audit()
        fid = self.findings("PHP-SQLI-INPUT")[0]["id"]
        self.write("a.php", AMAN)
        s = self.audit()
        self.assertEqual(self.findings("PHP-SQLI-INPUT")[0]["status"], "FIXED")
        self.assertGreaterEqual(s["stats"]["diperbaiki"], 1)
        self.write("a.php", RENTAN)
        s = self.audit()
        f = self.findings("PHP-SQLI-INPUT")
        self.assertEqual([(x["id"], x["status"]) for x in f], [(fid, "FAIL")])
        self.assertGreaterEqual(s["stats"]["muncul_kembali"], 1)

    def test_id_bertahan_saat_baris_bergeser_atau_berubah(self):
        self.write("a.php", RENTAN)
        self.audit()
        fid = self.findings("PHP-SQLI-INPUT")[0]["id"]
        self.write("a.php", "<?php\n\n\n" + RENTAN[6:])
        self.audit()
        f = self.findings("PHP-SQLI-INPUT")[0]
        self.assertEqual((f["id"], f["line"]), (fid, 4))
        self.write("a.php", RENTAN.replace("FROM t", "FROM tabel_lain"))
        self.audit()
        self.assertEqual([(x["id"], x["status"]) for x in self.findings("PHP-SQLI-INPUT")], [(fid, "FAIL")])

    def test_berkas_dikecualikan_bukan_diperbaiki(self):
        self.write("a.php", RENTAN)
        self.write("b.php", "<?php\n")
        self.audit()
        self.audit(exclude=["a.php"])
        self.assertEqual(self.findings("PHP-SQLI-INPUT")[0]["status"], "FAIL")
        (self.root / "a.php").unlink()
        self.audit()
        self.assertEqual(self.findings("PHP-SQLI-INPUT")[0]["note"], "Berkas dihapus")

    def test_audit_changes_dengan_git(self):
        self.write("a.php", RENTAN)
        self.write("Pengguna.php", "<?php\n")
        self.write("pakai.php", "<?php require 'Pengguna.php';\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-qm", "awal")
        self.write("Pengguna.php", "<?php echo $_GET['x'];\n")
        s = self.audit("CHANGES")
        self.assertEqual((s["kind"], s["scanned"], s["partial"]), ("perubahan Git", 1, True))
        self.assertEqual([r["file"] for r in s["related"]], ["pakai.php"])
        self.assertFalse(self.findings("HDR-CSP"), "ketiadaan tidak boleh disimpulkan dari audit sebagian")
        self.assertEqual(self.audit()["scanned"], 2)
        self.assertTrue(self.findings("PHP-SQLI-INPUT"))

    def test_env_tercatat_di_git(self):
        self.write(".env", "DB_PASSWORD=palsu-sekali\n")
        self.write("a.php", "<?php\n")
        self.git("init", "-q")
        self.git("add", "-f", ".")
        self.audit()
        self.assertEqual(self.findings("ENV-TRACKED")[0]["level"], 5)

    def test_env_templat_tanpa_nilai_bukan_kritis(self):
        self.write(".env.docker", "APP_KEY=\nDB_HOST=basisdata\nDB_PASSWORD=\n")
        self.write("a.php", "<?php\n")
        self.git("init", "-q")
        self.git("add", "-f", ".")
        self.audit()
        f = self.findings("ENV-TRACKED")[0]
        self.assertEqual((f["status"], f["level"]), ("NEEDS REVIEW", 1))

    def test_teknologi_baru_memicu_audit_penuh(self):
        self.write("a.php", "<?php\n")
        self.audit()
        self.write("Dockerfile", "FROM php:latest\n")
        s = self.audit()
        self.assertEqual((s["kind"], s["scanned"]), ("penuh", 2))

    def test_riwayat(self):
        self.write("a.php", RENTAN)
        self.audit()
        self.audit()
        self.assertEqual(len(Store(self.root).load("audit-history", [])), 2)
        self.assertEqual((self.root / ".audit" / ".gitignore").read_text().strip(), "*")


class SafetyTest(ProjectCase):
    def test_kode_sumber_tidak_berubah(self):
        self.example("attendance")
        before = snapshot(self.root)
        for cmd in (["AUDIT", "FULL"], ["SECURITY", "FIX"], ["SECURITY", "REVIEW"], ["SECURITY", "REPORT", "FULL", "--format", "md,json,html,docx,dashboard"], ["SECURITY", "RECHECK"], ["SECURITY", "CLEAR", "--yes"]):
            p = self.cli(*cmd)
            self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(snapshot(self.root), before)
        self.assertFalse((self.root / ".audit").exists())

    def test_rahasia_tidak_masuk_audit(self):
        rahasia = "Sandi-Palsu-778899"
        self.write("a.php", f"<?php $password = '{rahasia}';\n$t = '{FAKE_GITHUB}';\n")
        self.write(".env", f"DB_PASSWORD={rahasia}\n")
        self.audit()
        rg.write_reports(self.root, ar.last_summary(self.root), True, ["md", "json", "html", "dashboard"])
        out = self.cli("SECURITY", "FIX").stdout
        blob = out + "".join(p.read_text(encoding="utf-8") for p in (self.root / ".audit").rglob("*") if p.is_file())
        self.assertNotIn(rahasia, blob)
        self.assertNotIn(FAKE_GITHUB, blob)

    def test_alat_memerlukan_izin(self):
        self.write("a.py", "x=1\n")
        with mock.patch("subprocess.run") as run:
            with self.assertRaisesRegex(AsasError, "izin"):
                et.run_tool(self.root, "bandit")
            run.assert_not_called()

    def test_dinamis_memerlukan_izin_dan_host_terdaftar(self):
        self.write("a.php", "<?php\n")
        self.audit()
        with mock.patch("http.client.HTTPConnection") as c, mock.patch("http.client.HTTPSConnection") as cs:
            with self.assertRaisesRegex(AsasError, "izin"):
                ar.dynamic_check(self.root, "http://localhost/", load_config())
            with self.assertRaisesRegex(AsasError, "belum terdaftar"):
                ar.dynamic_check(self.root, "https://situs-lain.test/", load_config(), True)
            with self.assertRaises(AsasError):
                ar.dynamic_check(self.root, "file:///etc/passwd", load_config(), True)
            c.assert_not_called()
            cs.assert_not_called()

    def test_hapus_riwayat_memerlukan_konfirmasi(self):
        self.write("a.php", RENTAN)
        self.audit()
        self.assertEqual(self.cli("SECURITY", "CLEAR").returncode, 2)
        self.assertTrue((self.root / ".audit" / "findings.json").exists())

    def test_symlink_keluar_proyek_diabaikan(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as luar:
            (Path(luar) / "x.php").write_text(RENTAN)
            self.write("a.php", "<?php\n")
            try:
                (self.root / "tautan").symlink_to(luar, target_is_directory=True)
                (self.root / "y.php").symlink_to(Path(luar) / "x.php")
            except OSError:
                self.skipTest("symlink tidak didukung")
            self.assertEqual(self.audit()["total_files"], 1)


class ReviewTest(ProjectCase):
    def setUp(self):
        super().setUp()
        self.write("a.php", RENTAN)
        self.write("b.php", "<?php session_start();\n")
        self.audit()

    def test_mark(self):
        fid = self.findings("PHP-SQLI-INPUT")[0]["id"]
        with self.assertRaisesRegex(AsasError, "alasan"):
            ar.mark(self.root, fid, "VERIFIED")
        ar.mark(self.root, fid, "VERIFIED", "Dibaca langsung")
        self.audit()
        self.assertEqual(self.findings("PHP-SQLI-INPUT")[0]["status"], "VERIFIED")
        self.assertEqual(ar.last_summary(self.root)["verified"], 1)
        ar.mark(self.root, fid, "NOT APPLICABLE", "Kode mati")
        self.audit()
        self.assertEqual(ar.last_summary(self.root)["dismissed"], 1)

    def test_kontrol_gugur_saat_berkas_berubah(self):
        status = lambda: next(c["status"] for c in ar.last_summary(self.root)["controls"] if c["id"] == "C2-06")
        with self.assertRaises(AsasError):
            ar.set_control(self.root, "C2-06", "PASS", "tanpa bukti")
        with self.assertRaisesRegex(AsasError, "luar proyek"):
            ar.set_control(self.root, "C2-06", "PASS", "x", ["../../etc/passwd"])
        ar.set_control(self.root, "C2-06", "PASS", "Sesi diatur benar", ["b.php"])
        self.assertEqual(status(), "PASS")
        self.write("b.php", "<?php session_start(); // baru\n")
        self.assertEqual(status(), "NEEDS REVIEW")

    def test_tambah_temuan(self):
        item = json.loads((REPO / "templates" / "finding.json").read_text(encoding="utf-8"))
        item.update(file="b.php", line=1, evidence="$password = 'Sandi-Palsu-1234'")
        f = ar.add_finding(self.root, item)
        self.assertEqual((f["id"], f["score"], f["method"]), ("CAM-001", 16, "manual"))
        self.assertNotIn("Palsu", f["evidence"])
        self.assertEqual(ar.add_finding(self.root, item)["id"], "CAM-001")
        for bad in ({"line": 99}, {"control": "X"}, {"likelihood": 9}, {"module": "x"}, {"file": "tidak-ada.php"}, {"title": ""}):
            with self.assertRaises(AsasError):
                ar.add_finding(self.root, dict(item, **bad))
        self.write("b.php", "<?php\n")
        self.audit()
        self.assertEqual(self.findings("AI-REVIEW")[0]["status"], "NEEDS REVIEW")

    def test_cakupan_level_1_tetap_menyebut_risiko_tinggi(self):
        s = self.audit("LEVEL 1")
        self.assertGreaterEqual(s["outside"]["tinggi_kritis"], 1)
        self.assertIn("Di luar cakupan", self.cli("AUDIT", "LEVEL", "1").stdout)


class ReportTest(ProjectCase):
    def setUp(self):
        super().setUp()
        self.example("attendance")
        self.s = self.audit()

    def test_semua_format(self):
        made, warn = rg.write_reports(self.root, self.s, True, ["md", "json", "html", "docx", "dashboard"])
        self.assertEqual((len(made), warn), (5, []))
        md = (self.root / ".audit/reports/laporan-full.md").read_text(encoding="utf-8")
        for n in range(1, 16):
            self.assertIn(f"\n## {n}. ", md)
        self.assertNotIn("{{", md.replace("{{ ", ""))
        d = json.loads((self.root / ".audit/reports/laporan-full.json").read_text(encoding="utf-8"))
        self.assertEqual(len(d["findings"]), self.s["open"])
        with zipfile.ZipFile(self.root / ".audit/reports/laporan-full.docx") as z:
            self.assertIsNone(z.testzip())
            from xml.dom import minidom
            for n in z.namelist():
                minidom.parseString(z.read(n))

    def test_html_di_escape(self):
        (self.root / "resources/views/x.blade.php").write_text("{!! $a !!}<script>alert(1)</script>", encoding="utf-8")
        s = self.audit()
        rg.write_reports(self.root, s, True, ["html", "dashboard"])
        h = (self.root / ".audit/reports/laporan-full.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", h)
        self.assertIn("&lt;script&gt;alert", h)
        dash = (self.root / ".audit/reports/dashboard.html").read_text(encoding="utf-8")
        self.assertNotIn('application/json">null', dash)

    def test_pdf_tanpa_peramban(self):
        with mock.patch.object(rg, "find_browser", return_value=None):
            made, warn = rg.write_reports(self.root, self.s, False, ["pdf"])
        self.assertEqual(made, [])
        self.assertIn("Cetak", warn[0])


class DynamicTest(ProjectCase):
    def test_header_aktual(self):
        class H(http.server.BaseHTTPRequestHandler):
            hits = 0
            server_version, sys_version = "Apache/2.4.58", ""

            def do_GET(self):
                H.hits += 1
                self.send_response(302)
                self.send_header("Location", "/lain")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", "sesi=rahasia; Path=/")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.write("a.php", "<?php\n")
        self.audit()
        ar.dynamic_check(self.root, f"http://127.0.0.1:{srv.server_port}/", load_config(), True)
        self.assertEqual(H.hits, 1, "hanya satu permintaan dan pengalihan tidak diikuti")
        st = {f["rule"]: f["status"] for f in self.findings()}
        self.assertEqual((st["HDR-XCTO"], st["HDR-CSP"], st["DYN-VERSION"], st["DYN-COOKIE"]), ("NOT APPLICABLE", "VERIFIED", "VERIFIED", "VERIFIED"))
        self.assertNotIn("rahasia", json.dumps(self.findings("DYN-COOKIE")))


class ToolParserTest(ProjectCase):
    def test_parser(self):
        self.write("a.py", "x\n")
        b = et.parse_bandit({"results": [{"filename": "./a.py", "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_cwe": {"id": 78}, "test_id": "B602", "test_name": "shell", "line_number": 1, "issue_text": "t"}]}, self.root)
        self.assertEqual((b[0]["file"], b[0]["refs"], b[0]["status"]), ("a.py", ["CWE-78"], "FAIL"))
        g = et.parse_gitleaks([{"RuleID": "jwt", "File": str(self.root / "a.py"), "StartLine": 1, "Secret": "JANGAN-DISIMPAN"}], self.root)
        self.assertNotIn("JANGAN", json.dumps(g))
        n = et.parse_npm({"vulnerabilities": {"lodash": {"via": [{"url": "https://github.com/advisories/GHSA-x", "severity": "high", "title": "t", "range": "<4"}]}, "y": {"via": ["lodash"]}}})
        self.assertEqual([x["rule"] for x in n], ["npm:GHSA-x"])
        c = et.parse_composer({"advisories": {"a/b": [{"cve": "CVE-X", "severity": "critical", "title": "t", "affectedVersions": "<1"}]}})
        self.assertEqual((c[0]["likelihood"], c[0]["impact"]), (4, 5))
        self.assertEqual(et.parse_composer({"advisories": []}), [])
        p = et.parse_pip({"dependencies": [{"name": "x", "version": "1", "vulns": [{"id": "PYSEC-1", "description": "d"}]}]})
        self.assertEqual(p[0]["control"], "C2-25")
        with self.assertRaises(AsasError):
            et.parse_npm({"error": {}})


class CliTest(ProjectCase):
    def test_perintah_utama(self):
        self.example("attendance")
        p = self.cli("AUDIT SECURITY")
        self.assertEqual(p.returncode, 0, p.stderr)
        for t in ("SECURITY AUDIT RESULT", "RISK SUMMARY", "FINDINGS", "RECOMMENDATIONS", "STATUS", "Audit Partial"):
            self.assertIn(t, p.stdout)
        for sc in ("LEVEL 1", "LEVEL 2", "LEVEL 1-2", "FULL", "GPS", "CAMERA", "ATTENDANCE", "API", "DATABASE", "AUTH", "PRIVACY", "LARAVEL", "XAMPP", "CHANGES"):
            self.assertEqual(self.cli("AUDIT", *sc.split()).returncode, 0, sc)
        for c in (["STATUS"], ["HELP"], ["REVIEW", "GPS"], ["TOOLS"], ["REPORT"]):
            self.assertEqual(self.cli("SECURITY", *c).returncode, 0, c)

    def test_eco_tidak_menyembunyikan_temuan_tinggi(self):
        for i in range(30):
            self.write(f"f{i}.php", "<?php echo $_GET['a'];\n" + f"eval($x{i}); $h = md5($password{i});\n")
        out = self.cli("AUDIT", "SECURITY").stdout
        self.assertIn("+29 lokasi", out)
        self.assertIn("High        : 90", out)

    def test_galat_ramah(self):
        for a in (["AUDIT", "SECURITY"], ["SECURITY", "STATUS"], ["AUDIT", "NGAWUR"], ["SECURITY", "FIX", "X-1"], ["HALO"]):
            p = self.cli(*a)
            self.assertEqual(p.returncode, 2, a)
            self.assertIn("ASAS:", p.stderr)
            self.assertNotIn("Traceback", p.stderr)

    def test_fail_on(self):
        self.write("a.php", RENTAN)
        self.assertEqual(self.cli("AUDIT", "SECURITY", "--fail-on", "high").returncode, 1)
        self.write("a.php", AMAN)
        self.assertEqual(self.cli("AUDIT", "SECURITY", "--fail-on", "high").returncode, 0)


if __name__ == "__main__":
    unittest.main()
