# -*- coding: utf-8 -*-
"""Разовая загрузка драйверов БД в bin\\db_drivers (для включения в полный релиз).

Запуск (вне песочницы): download_db_drivers.bat или
    bin\\python\\python.exe download_db_drivers.py

- Ставит psycopg + psycopg-binary (PostgreSQL), pyodbc (MS SQL), PyMySQL (MySQL / MariaDB).
- В bin\\python НЕ пишет ничего (--target bin\\db_drivers, --no-deps).
- Прокси и пароль берутся из bin\\.env (поддерживается dpapi:-шифрование, как в КРАБе).
"""
import ctypes
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BIN = ROOT / "bin"
PY = BIN / "python" / "python.exe"
TARGET = BIN / "db_drivers"
ENV_FILE = BIN / ".env"
PACKAGES = ["psycopg", "psycopg-binary", "pyodbc", "PyMySQL"]


def _dpapi_decrypt(b64text):
    import base64
    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.c_void_p)]
    raw = base64.b64decode(b64text)
    buf = ctypes.create_string_buffer(raw, len(raw))
    bin_ = _BLOB(len(raw), ctypes.cast(buf, ctypes.c_void_p))
    bout = _BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(bin_), None, None, None, None, 0, ctypes.byref(bout)):
        raise RuntimeError("DPAPI: не удалось расшифровать значение .env")
    try:
        return ctypes.string_at(bout.pbData, bout.cbData).decode("utf-8")
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(bout.pbData))


def read_env_file():
    values = {}
    if not ENV_FILE.is_file():
        return values
    for line in ENV_FILE.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        values[k] = v
    return values


def build_proxy_url(file_env):
    raw = ""
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        raw = (file_env.get(key) or os.environ.get(key) or "").strip()
        if raw:
            break
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    user = (file_env.get("PROXY_USER") or file_env.get("PROXY_LOGIN")
            or os.environ.get("PROXY_USER") or "").strip()
    pwd = ""
    for key in ("PROXY_PASSWORD", "PROXY_PASS"):
        v = (file_env.get(key) or os.environ.get(key) or "").strip()
        if v:
            pwd = v
            break
    if pwd.startswith("dpapi:"):
        try:
            pwd = _dpapi_decrypt(pwd[6:].strip())
        except Exception as e:
            print("ВНИМАНИЕ: не удалось расшифровать пароль прокси:", e)
            pwd = ""
    parsed = urllib.parse.urlparse(raw)
    if user and "@" not in (parsed.netloc or ""):
        auth = urllib.parse.quote(user, safe="")
        if pwd:
            auth += ":" + urllib.parse.quote(pwd, safe="")
        raw = urllib.parse.urlunparse(parsed._replace(netloc=auth + "@" + (parsed.netloc or "")))
    return raw


def folder_size_mb(path):
    total = 0
    for r, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(r, f))
            except OSError:
                pass
    return total / (1024 * 1024)


def main():
    if not PY.is_file():
        print("ОШИБКА: не найден", PY)
        return 2
    fe = read_env_file()
    proxy = build_proxy_url(fe)
    print("Целевая папка:", TARGET)
    print("Прокси для pip:", (urllib.parse.urlunparse(urllib.parse.urlparse(proxy)._replace(netloc=urllib.parse.urlparse(proxy).netloc.split("@")[-1])) if proxy else "(не задан)"))
    TARGET.mkdir(parents=True, exist_ok=True)

    env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONPATH",)}
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONPATH"] = ""
    env.pop("PIP_CONFIG_FILE", None)

    cmd = [str(PY), "-s", "-m", "pip", "install",
           "--disable-pip-version-check", "--no-input", "--no-deps",
           "--upgrade", "--target", str(TARGET)]
    if proxy:
        cmd += ["--proxy", proxy]
        env["HTTPS_PROXY"] = proxy
        env["HTTP_PROXY"] = proxy
    cmd += PACKAGES

    print("\nСкачиваю:", ", ".join(PACKAGES), "\n")
    rc = subprocess.run(cmd, env=env, cwd=str(BIN)).returncode
    if rc != 0:
        print("\nОШИБКА pip, код:", rc)
        return rc

    # Проверка импорта каждого драйвера в отдельном процессе
    check = subprocess.run(
        [str(PY), "-s", "-c",
         "import sys; sys.path.insert(0, r'%s'); import psycopg, pyodbc, pymysql; "
         "print('psycopg', psycopg.__version__); print('pyodbc', pyodbc.version); print('PyMySQL', pymysql.__version__)" % str(TARGET)],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
    print("\n=== Проверка импорта ===")
    print(check.stdout or check.stderr)
    if check.returncode != 0:
        print("Импорт не прошёл (код %s)" % check.returncode)
        return check.returncode

    print("Размер папки bin\\db_drivers: %.1f МБ" % folder_size_mb(str(TARGET)))
    print("Готово: теперь запускайте build_release.ps1 — драйверы войдут в полный архив.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
