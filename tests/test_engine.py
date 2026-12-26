import json
import re
import unittest

from tests.helpers import FAKE_AWS, FAKE_GITHUB, REPO, ProjectCase
from core.common import AsasError, load_json, mask
from core.project_detector import detect, relevant_modules
from core.common import load_config, walk
from core.risk_engine import RiskEngine
from core.scanner import dedupe, load_rules


class DetectionTest(ProjectCase):
    def tech(self):
        return detect(self.root, walk(self.root, load_config()))

    def test_absensi_laravel(self):
        self.example("attendance")
        t = self.tech()
        self.assertLessEqual({"laravel", "gps", "camera", "attendance", "biometric", "mysql"}, set(t))
        self.assertLessEqual({"gps", "camera", "attendance", "laravel", "privacy"}, set(relevant_modules(t)))

    def test_flask_tidak_mengaktifkan_modul_gps(self):
        self.write("requirements.txt", "Flask==3.0\n")
        self.write("app.py", "from flask import Flask\n")
        t = self.tech()
        self.assertIn("flask", t)
        self.assertFalse({"gps", "camera", "laravel"} & set(relevant_modules(t)))

    def test_node_docker_iot(self):
        self.write("package.json", json.dumps({"dependencies": {"express": "^5", "vue": "^3"}}))
        self.write("Dockerfile", "FROM node:22\n")
        self.write("alat.ino", "#include <ESP8266WiFi.h>\n")
        self.assertLessEqual({"express", "vue", "node", "docker", "iot"}, set(self.tech()))

    def test_manifest_rusak_tidak_menghentikan(self):
        self.write("composer.json", "{rusak")
        self.write("index.php", "<?php echo 1;")
        self.assertIn("php", self.tech())

    def test_node_modules_dilewati_lock_dicatat(self):
        self.write("node_modules/x/index.js", "eval(a)")
        self.write("composer.lock", "{}")
        self.write("a.php", "<?php")
        f = walk(self.root, load_config())
        self.assertEqual(f["text"], ["a.php"])
        self.assertEqual(f["locks"], ["composer.lock"])


class RiskTest(unittest.TestCase):
    def test_semua_kombinasi(self):
        r = RiskEngine()
        batas = lambda n: 1 if n <= 4 else 2 if n <= 8 else 3 if n <= 12 else 4 if n <= 19 else 5
        for l in range(1, 6):
            for i in range(1, 6):
                a = r.assess(l, i)
                self.assertEqual((a["score"], a["level"]), (l * i, batas(l * i)))
                self.assertTrue(a["basis"])

    def test_nilai_tidak_sah(self):
        for bad in ((0, 3), (6, 1), (2.5, 2), (True, 2), ("3", 3)):
            with self.assertRaises(AsasError):
                RiskEngine().assess(*bad)

    def test_kebijakan_berlubang_ditolak(self):
        p = load_json(REPO / "config" / "risk-policy.json")
        p["bands"][1]["min"] = 6
        with self.assertRaises(AsasError):
            RiskEngine(p)


class MaskTest(unittest.TestCase):
    def test_rahasia_tidak_tersisa(self):
        rahasia = "Rahasia-Palsu-998877"
        kasus = [f"$password = '{rahasia}';", f"DB_PASSWORD={rahasia}", f"new PDO('mysql:host=x', 'root', '{rahasia}')",
                 f"mysql://user:{rahasia}@host/db", f"Authorization: Bearer {rahasia}", f'WiFi.begin("ssid", "{rahasia}")',
                 f"'api_key' => \"{rahasia}\"", f"bcrypt('{rahasia}')"]
        for k in kasus:
            self.assertNotIn(rahasia, mask(k), k)
        self.assertNotIn(FAKE_GITHUB, mask("x = " + FAKE_GITHUB))
        self.assertNotIn(FAKE_AWS, mask("x = " + FAKE_AWS))

    def test_data_pribadi(self):
        t = mask("budi@contoh.test 1271010101900001 081234567890")
        for x in ("budi@", "1271010101900001", "081234567890"):
            self.assertNotIn(x, t)

    def test_kode_biasa_tidak_berubah(self):
        for k in ("$password = $request->password;", "SELECT id FROM users", "const total = 12345;"):
            self.assertEqual(mask(k), k)


class RuleDataTest(unittest.TestCase):
    def test_data_konsisten(self):
        controls = {c["id"] for c in load_json(REPO / "config" / "controls.json")}
        fixes, ev = load_json(REPO / "config" / "fixes.json"), load_json(REPO / "config" / "evidence.json")
        for r in load_rules():
            self.assertIn(r["control"], controls, r["id"])
            self.assertIn(r["fix"], fixes, r["id"])
            self.assertRegex(r["cwe"], r"^CWE-\d+$")
            self.assertRegex(r["owasp"], r"^A(0[1-9]|10):2025$")
            if r.get("type") == "absent":
                self.assertIn(r["evidence"], ev, r["id"])

    def test_jumlah_kontrol_sesuai_spesifikasi(self):
        ids = [c["id"] for c in load_json(REPO / "config" / "controls.json")]
        n = lambda p: sum(i.startswith(p) for i in ids)
        self.assertEqual((n("C1-"), n("C2-"), n("C-GPS"), n("C-CAM"), n("C-ATT"), n("C-PRIV")), (20, 35, 8, 10, 9, 9))

    def test_semua_json_valid(self):
        for p in REPO.rglob("*.json"):
            if ".audit" not in p.parts:
                json.loads(p.read_text(encoding="utf-8"))


class RuleBehaviourTest(ProjectCase):
    # (berkas, isi, aturan yang harus muncul, aturan yang tidak boleh muncul)
    KASUS = [
        ("a.php", "<?php $r = $db->query(\"SELECT * FROM u WHERE id=\" . $_GET['id']);", {"PHP-SQLI-INPUT"}, set()),
        ("a.php", "<?php $s = $pdo->prepare('SELECT * FROM u WHERE id = ?'); $s->execute([$_GET['id']]);", set(), {"PHP-SQLI-INPUT", "PHP-SQLI-VAR"}),
        ("a.php", "<?php echo $_GET['q'];", {"PHP-XSS-ECHO"}, set()),
        ("a.php", "<?php echo htmlspecialchars($_GET['q']);", set(), {"PHP-XSS-ECHO", "PHP-XSS-TAINT"}),
        ("a.php", "<?php\n$n = $_GET['n'];\necho \"<b>$n</b>\";", {"PHP-XSS-TAINT"}, set()),
        ("a.php", "<?php\n$n = 'tetap';\necho \"<b>$n</b>\";", set(), {"PHP-XSS-TAINT"}),
        ("a.php", "<?php\n$p = $_GET['p'];\ninclude $p;", {"PHP-LFI-TAINT"}, set()),
        ("a.php", "<?php // eval($x)", set(), {"CODE-EVAL"}),
        ("a.php", "<?php if (password_verify($a, $b)) { session_regenerate_id(true); }", set(), {"SESSION-FIXATION"}),
        ("a.php", "<?php $h = md5($password);", {"HASH-WEAK"}, set()),
        ("a.php", "<?php $h = password_hash($password, PASSWORD_DEFAULT);", set(), {"HASH-WEAK", "SEED-DEFAULT-PW"}),
        ("x.blade.php", "<form method=\"POST\">@csrf</form>{{ $a }}", set(), {"CSRF-FORM", "LAR-BLADE-RAW"}),
        ("x.blade.php", "{!! $isi !!}", {"LAR-BLADE-RAW"}, set()),
        ("a.py", "cur.execute(f\"SELECT * FROM u WHERE id={i}\")", {"PY-SQLI"}, set()),
        ("a.py", "cur.execute('SELECT * FROM u WHERE id=%s', (i,))", set(), {"PY-SQLI"}),
        ("a.js", "db.query(`SELECT * FROM u WHERE id=${id}`)", {"JS-SQLI"}, set()),
        ("a.js", "db.query('SELECT * FROM u WHERE id=?', [id]); el.innerHTML = '';", set(), {"JS-SQLI", "JS-INNERHTML"}),
        (".htaccess", "Options +Indexes", {"SRV-DIRLIST"}, set()),
        (".htaccess", "Options -Indexes", set(), {"SRV-DIRLIST"}),
        (".env", "APP_ENV=production\nAPP_DEBUG=true\n", {"CFG-DEBUG-PROD"}, {"CFG-DEBUG-LOCAL"}),
        (".env", "APP_ENV=local\nAPP_DEBUG=true\n", {"CFG-DEBUG-LOCAL"}, {"CFG-DEBUG-PROD"}),
        ("kunci.txt", "token " + FAKE_GITHUB, {"SECRET-TOKEN"}, set()),
        ("a.php", "<?php $c = ['password' => 'required|min:8|confirmed'];", set(), {"SECRET-HARDCODED"}),
        ("Dockerfile", "FROM php:8.3-apache\nUSER www-data\nCMD [\"x\"]\n", set(), {"DOCKER-LATEST", "DOCKER-ROOT"}),
        ("a.ino", "WiFi.begin(\"kantor\", \"sandi-palsu\");", {"IOT-WIFI-SECRET"}, set()),
        ("AndroidManifest.xml", "<application android:debuggable=\"true\">", {"MOB-DEBUGGABLE"}, set()),
    ]

    def test_kasus_positif_dan_negatif(self):
        for rel, isi, harus, larang in self.KASUS:
            with self.subTest(isi=isi):
                for p in self.root.iterdir():
                    p.unlink() if p.is_file() else __import__("shutil").rmtree(p)
                self.write(rel, isi)
                self.write("dasar.php", "<?php\n")
                self.audit("FULL")
                ada = {f["rule"] for f in self.findings()}
                self.assertLessEqual(harus, ada)
                self.assertFalse(larang & ada, larang & ada)

    def test_asal_input_menaikkan_skor(self):
        self.write("a.php", "<?php\nfunction a() {\n $id = $_GET['id'];\n $q = \"SELECT * FROM t WHERE id=$id\";\n}\nfunction b($id) {\n $q = \"SELECT * FROM t WHERE no=$id\";\n}\n"
                            "function c() {\n $id = (int) $_GET['id'];\n $q = \"SELECT * FROM t WHERE x=$id\";\n}\n")
        self.audit()
        skor = {f["line"]: f["score"] for f in self.findings("PHP-SQLI-VAR")}
        self.assertEqual(skor, {4: 25, 7: 10, 11: 10})

    def test_dedup(self):
        a = {"file": "a", "line": 3, "control": "C2-12", "rule": "X", "evidence": "", "likelihood": 3, "impact": 5}
        b = dict(a, rule="Y", likelihood=5)
        self.assertEqual([f["rule"] for f in dedupe([a, b, dict(a)])], ["Y"])
        self.write("a.php", "<?php $db->query(\"SELECT * FROM t WHERE a='$_GET[x]'\" . $_GET['id']);")
        self.audit()
        self.assertEqual(len([f for f in self.findings() if f["control"] == "C2-12"]), 1)

    def test_contoh_absensi(self):
        self.example("attendance")
        s = self.audit()
        ada = {f["rule"] for f in self.findings()}
        self.assertLessEqual({"GPS-CLIENT-FLAG", "GPS-NO-RANGE", "GPS-NO-SERVER-CHECK", "CAM-PUBLIC-STORE", "CAM-FILE-INPUT", "ATT-CLIENT-TIME",
                              "ATT-ID-REQUEST", "ATT-APPROVE", "ATT-NO-DEDUP", "PRIV-BIOMETRIC-PLAIN", "LAR-IDOR"}, ada)
        for f in self.findings():
            self.assertTrue(re.match(r"^(SEC|GPS|CAM|ATT|API|DB|AUTH|PRIV)-\d{3}$", f["id"]))
        self.assertEqual(s["state"], "Partial")


if __name__ == "__main__":
    unittest.main()
