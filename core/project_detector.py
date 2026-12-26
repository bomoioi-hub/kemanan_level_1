"""Deteksi teknologi dan domain aplikasi, lalu pemilihan modul yang relevan."""
import json
import re

from .common import ext_of, read_text

DEPS = {  # potongan nama paket -> teknologi
    "laravel/framework": "laravel", "django": "django", "flask": "flask", "fastapi": "fastapi", "express": "express",
    "react": "react", "vue": "vue", "bootstrap": "bootstrap", "openai": "ai", "anthropic": "ai", "@anthropic-ai/sdk": "ai",
    "langchain": "ai", "transformers": "ai", "google-generativeai": "ai", "google-genai": "ai", "torch": "ai",
    "tensorflow": "ai", "paho-mqtt": "iot", "mqtt": "iot", "react-native": "mobile", "flutter": "mobile",
    "face-recognition": "biometric", "face-api.js": "biometric", "insightface": "biometric", "deepface": "biometric",
    "mysqlclient": "mysql", "pymysql": "mysql", "mysql2": "mysql", "psycopg2": "postgresql", "psycopg2-binary": "postgresql", "pg": "postgresql",
    "boto3": "cloud", "aws-sdk": "cloud", "google-cloud-storage": "cloud", "aws/aws-sdk-php": "cloud",
}
SIGNALS = {  # domain -> pola pada kode (bukan dokumentasi)
    "gps": r"navigator\.geolocation|geofence|\b(latitude|longitude)\b",
    "camera": r"getUserMedia|MediaRecorder|cv2\.VideoCapture|ImageCapture",
    "attendance": r"\b(absensi|presensi|attendances?|check_?in_?time|jam_masuk)\b",
    "biometric": r"face_?(descriptor|embedding|encoding|recognition)|sidik_?jari|fingerprint_?(data|template|reader|scanner)|verifikasi_?wajah",
    "bootstrap": r"bootstrap(\.bundle)?(\.min)?\.(css|js)|bootstrap@\d",
    "mysql": r"mysqli|pdo_mysql|mysql:host|DB_CONNECTION\s*=\s*mysql",
    "postgresql": r"pg_connect|pgsql:|DB_CONNECTION\s*=\s*pgsql",
    "iot": r"\bESP8266WiFi|\bWiFi\.begin|PubSubClient",
    "api": r"Route::apiResource|@app\.(get|post)\(|\b(app|router)\.(get|post|put|delete)\(\s*['\"`]/|header\(\s*['\"]Content-Type:\s*application/json|response\(\)->json",
}
CODE = set("php js jsx ts tsx vue mjs cjs py html htm java kt dart ino cpp h env sql".split())
LABEL = {"laravel": "Laravel", "php": "PHP Native", "django": "Django", "flask": "Flask", "fastapi": "FastAPI", "express": "Express.js",
         "react": "React", "vue": "Vue.js", "node": "Node.js", "python": "Python", "bootstrap": "Bootstrap", "mysql": "MySQL/MariaDB",
         "postgresql": "PostgreSQL", "xampp": "XAMPP", "docker": "Docker", "mobile": "Mobile", "iot": "IoT", "ai": "AI", "gps": "GPS",
         "camera": "Kamera", "attendance": "Absensi", "biometric": "Biometrik", "cloud": "Cloud", "api": "REST API",
         "typescript": "TypeScript", "javascript": "JavaScript", "html": "HTML/CSS"}


def _dependencies(name, text):
    if name in ("composer.json", "package.json"):
        try:
            data = json.loads(text)
            return {k.lower() for sec in ("require", "require-dev", "dependencies", "devDependencies") for k in (data.get(sec) or {})}
        except (ValueError, AttributeError, TypeError):
            return set()
    return {m.lower() for m in re.findall(r"(?m)^\s*['\"]?([A-Za-z][\w.\-]*)", text)}


def detect(root, files):
    tech = {}

    def add(name, why):
        tech.setdefault(name, why)

    names = files["text"] + files["other"] + files["locks"]
    if "htdocs" in [p.lower() for p in root.resolve().parts]:
        add("xampp", "lokasi di dalam htdocs")
    signals = {k: re.compile(v, re.I) for k, v in SIGNALS.items()}
    for rel in names:
        name, ext = rel.rsplit("/", 1)[-1], ext_of(rel)
        if name == "artisan":
            add("laravel", rel)
        elif name == "manage.py":
            add("django", rel)
        elif name.startswith("Dockerfile") or "compose" in name and ext in ("yml", "yaml"):
            add("docker", rel)
        elif name in ("AndroidManifest.xml", "pubspec.yaml", "Info.plist"):
            add("mobile", rel)
        elif name in ("httpd-xampp.conf", "xampp-control.ini"):
            add("xampp", rel)
        for e, t in (("php", "php"), ("py", "python"), ("ino", "iot"), ("tf", "cloud"), ("ts", "typescript"), ("tsx", "typescript"),
                     ("js", "javascript"), ("html", "html"), ("vue", "vue")):
            if ext == e:
                add(t, rel)
    for rel in files["text"]:
        name = rel.rsplit("/", 1)[-1]
        text = read_text(root / rel)
        if text is None:
            continue
        if name in ("composer.json", "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "pubspec.yaml"):
            if name == "package.json":
                add("node", rel)
            for dep in _dependencies(name, text):
                if dep in DEPS:
                    add(DEPS[dep], rel)
        if ext_of(rel) in CODE or name.startswith(".env"):
            for t, rx in signals.items():
                if t not in tech and rx.search(text):
                    add(t, rel)
    if "laravel" in tech:
        tech.pop("php", None)
    web = {"laravel", "php", "django", "flask", "fastapi", "express", "react", "vue", "html"}
    if web & set(tech):
        tech["web"] = "aplikasi web"
    return tech


def framework_label(tech):
    names = [LABEL[t] for t in LABEL if t in tech and t not in ("html", "javascript")]
    return ", ".join(names) or "tidak dikenali"


ALL_MODULES = ["level-1", "level-2", "authentication", "authorization", "api", "database", "gps", "camera", "attendance", "privacy", "laravel", "server", "platform"]


def relevant_modules(tech):
    t = set(tech)
    mods = ["level-1", "level-2", "server"]
    if t & {"web", "python", "node"}:
        mods += ["authentication", "authorization", "database", "privacy"]
    if t & {"api", "laravel", "fastapi", "express"}:
        mods.append("api")
    mods += [m for m in ("gps", "camera", "attendance", "laravel") if m in t]
    if t & {"docker", "cloud", "mobile", "iot", "ai"}:
        mods.append("platform")
    if t & {"gps", "camera", "biometric"} and "privacy" not in mods:
        mods.append("privacy")
    return [m for m in ALL_MODULES if m in mods]
