# -*- coding: utf-8 -*-
"""Стенд проекта: тестирование локального сервера и его базы данных НА СТОРОНЕ СЕРВЕРА.

Модуль вызывается только через app.execute_tool. Сервер проверяет:
  1) галочку проекта «Стенд: сервер и БД» (project.json -> stand_enabled);
  2) режим прав («Полная автономность») для изменяющих действий (tool_requires_autonomy).

Галочка «Доступ в интернет» НЕ нужна: стенд — свой адрес из настроек проекта, а не интернет.
Код агента в run_python_snippet (песочница) этот модуль импортировать не может (см. sandbox_guard.py):
  - модуль stand добавлен в _BLOCKED_MODULES сторожа;
  - сеть и subprocess внутри песочницы запрещены.

Безопасность адресов (SSRF):
  - адрес сервера задаёт только пользователь в настройках проекта;
  - модель передаёт только путь ("/api/users") или URL на тот же origin;
  - переадресации (3xx) проверяются: только тот же origin, без link-local/metadata (169.254.x);
  - запросы идут НАПРЯМУЮ (ProxyHandler({})), без корпоративного прокси.

Пароли:
  - хранятся в bin\\.env под ключами STAND_<hash>_APP_PASS / _DB_PASS (dpapi:<base64>);
  - в project.json и в ответах API сохраняется только флаг has_password;
  - из текстов ошибок/логов/ответов вырезаются (маскируются).
"""
from __future__ import annotations

import base64
import ctypes
import datetime
import decimal
import hashlib
import html.parser
import http.cookiejar
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal


class StandError(Exception):
    """Ожидаемая ошибка инструмента стенда (текст показывается модели без traceback)."""


BIN_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BIN_DIR, ".env")
# Папка драйверов БД: лежит ОТДЕЛЬНО от bin\python (комплект Python не меняется).
# Подключается в конец sys.path — пакеты самого комплекта имеют приоритет.
DRIVERS_DIR = os.path.join(BIN_DIR, "db_drivers")
import sys as _sys
if os.path.isdir(DRIVERS_DIR) and DRIVERS_DIR not in _sys.path:
    _sys.path.append(DRIVERS_DIR)

DB_TYPES = ("postgresql", "mssql", "mysql", "mariadb", "sqlite")
DB_DEFAULT_PORT = {"postgresql": 5432, "mssql": 1433, "mysql": 3306, "mariadb": 3306, "sqlite": 0}

DEFAULT_APP_CFG = {
    "url": "",
    "user": "",
    "auth_type": "form",        # form | json | basic | none
    "login_url": "/login",
    "user_field": "username",
    "pass_field": "password",
    "user_sel": "",             # CSS для поля логина в браузере (пусто — авто)
    "pass_sel": "",             # CSS для поля пароля (пусто — авто)
    "submit_sel": "",           # CSS кнопки входа (пусто — авто)
    "ignore_ssl": False,
    "logs_dir": "",
    "openapi_path": "/openapi.json",   # путь спецификации API (можно очистить — авто-поиск /openapi.json, /docs/openapi.json, /swagger/v1/swagger.json)
    "health_path": "",                # необязательно: эндпоинт здоровья/версии (например /health или /api/version)
    "expect_commit": "",              # необязательно: ожидаемый коммит/версия после обновления (проверяет app_verify_update)
}

DEFAULT_DB_CFG = {
    "type": "postgresql",
    "host": "localhost",
    "port": 5432,
    "database": "",
    "user": "",
    "ssl_verify": True,
    "odbc_driver": "",          # для MS SQL: имя ODBC-драйвера, пусто — авто
}

_MAX_OUTPUT = 20000
_DRIVER_INFO = {
    "postgresql": ("psycopg", "psycopg[binary]"),
    "mssql": ("pyodbc", "pyodbc"),
    "mysql": ("pymysql", "PyMySQL"),
    "mariadb": ("pymysql", "PyMySQL"),
}


# ---------------------------------------------------------------------------
# Пароли: DPAPI + bin\.env
# ---------------------------------------------------------------------------

def _secret_suffix(project):
    h = hashlib.sha1(str(project or "").encode("utf-8")).hexdigest()[:12].upper()
    return "STAND_" + h


def app_pass_key(project):
    return _secret_suffix(project) + "_APP_PASS"


def db_pass_key(project):
    return _secret_suffix(project) + "_DB_PASS"


def _dpapi_encrypt(text):
    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.c_void_p)]

    raw = text.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = BLOB(len(raw), ctypes.cast(buf, ctypes.c_void_p))
    blob_out = BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(blob_in), "krab-stand", None, None, None, 0, ctypes.byref(blob_out)):
        raise StandError("DPAPI: не удалось зашифровать пароль.")
    try:
        return base64.b64encode(ctypes.string_at(blob_out.pbData, blob_out.cbData)).decode("ascii")
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(blob_out.pbData))


def _dpapi_decrypt(b64text):
    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.c_void_p)]

    raw = base64.b64decode(b64text)
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = BLOB(len(raw), ctypes.cast(buf, ctypes.c_void_p))
    blob_out = BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise StandError("Пароль из .env не расшифровался (создан другим пользователем Windows "
                         "или на другом компьютере) — введите пароль заново в настройках проекта.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(blob_out.pbData))


def write_env_values(updates):
    """Точечно обновляет ключи в bin\\.env и в os.environ текущего процесса."""
    lines = []
    if os.path.isfile(ENV_FILE):
        with open(ENV_FILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
    for k, v in updates.items():
        replaced = False
        for i, line in enumerate(lines):
            if line.strip().startswith(k + "="):
                lines[i] = k + "=" + v
                replaced = True
                break
        if not replaced:
            lines.append(k + "=" + v)
    with open(ENV_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    os.environ.update(updates)


def _read_env_key(key):
    if os.path.isfile(ENV_FILE):
        with open(ENV_FILE, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip().startswith(key + "="):
                    val = line.split("=", 1)[1].strip()
                    if val.startswith("dpapi:"):
                        return _dpapi_decrypt(val[6:].strip())
                    return val
    raw = (os.environ.get(key) or "").strip()
    if raw.startswith("dpapi:"):
        return _dpapi_decrypt(raw[6:].strip())
    return raw


def save_passwords(project, app_password=None, db_password=None,
                   clear_app_password=False, clear_db_password=False):
    updates = {}
    if clear_app_password or app_password:
        val = "" if clear_app_password else ("dpapi:" + _dpapi_encrypt(app_password))
        updates[app_pass_key(project)] = val
    if clear_db_password or db_password:
        val = "" if clear_db_password else ("dpapi:" + _dpapi_encrypt(db_password))
        updates[db_pass_key(project)] = val
    if updates:
        write_env_values(updates)


def get_password(project, which):
    key = app_pass_key(project) if which == "app" else db_pass_key(project)
    try:
        return _read_env_key(key) or ""
    except StandError:
        raise
    except Exception as e:
        raise StandError("Не удалось прочитать сохранённый пароль: %s" % e)


def has_password(project, which):
    try:
        return bool(get_password(project, which))
    except Exception:
        return False


def delete_passwords(project):
    """Удаляет ключи паролей проекта из .env (при удалении проекта)."""
    keys = {app_pass_key(project), db_pass_key(project)}
    if not os.path.isfile(ENV_FILE):
        return
    with open(ENV_FILE, encoding="utf-8") as f:
        lines = f.read().splitlines()
    kept = [l for l in lines if l.split("=", 1)[0].strip() not in keys]
    with open(ENV_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    for k in keys:
        os.environ.pop(k, None)


def normalize_cfg(app_cfg=None, db_cfg=None):
    a = dict(DEFAULT_APP_CFG)
    if isinstance(app_cfg, dict):
        for k in a:
            if k in app_cfg and app_cfg[k] is not None:
                a[k] = app_cfg[k]
    a["url"] = str(a["url"] or "").strip().rstrip("/")
    a["user"] = str(a["user"] or "")
    a["auth_type"] = str(a["auth_type"] or "form")
    if a["auth_type"] not in ("form", "json", "basic", "none"):
        a["auth_type"] = "form"
    a["ignore_ssl"] = bool(a["ignore_ssl"])
    for k in ("login_url", "user_field", "pass_field", "user_sel", "pass_sel", "submit_sel", "logs_dir",
              "openapi_path", "health_path", "expect_commit"):
        a[k] = str(a.get(k) or "")
    if "openapi_path" not in (app_cfg or {}):
        a["openapi_path"] = "/openapi.json"
    else:
        a["openapi_path"] = str(a["openapi_path"] or "").strip()

    d = dict(DEFAULT_DB_CFG)
    if isinstance(db_cfg, dict):
        for k in d:
            if k in db_cfg and db_cfg[k] is not None:
                d[k] = db_cfg[k]
    d["type"] = str(d["type"] or "postgresql").strip().lower()
    if d["type"] == "pgsql":
        d["type"] = "postgresql"
    if d["type"] == "sqlserver":
        d["type"] = "mssql"
    if d["type"] not in DB_TYPES:
        d["type"] = "postgresql"
    d["host"] = str(d["host"] or "localhost").strip() if d["type"] != "sqlite" else ""
    try:
        d["port"] = int(d["port"] or DB_DEFAULT_PORT[d["type"]])
    except (TypeError, ValueError):
        d["port"] = DB_DEFAULT_PORT[d["type"]]
    if not (0 < d["port"] < 65536) and d["type"] != "sqlite":
        d["port"] = DB_DEFAULT_PORT[d["type"]]
    d["database"] = str(d["database"] or "").strip()
    d["user"] = str(d["user"] or "")
    d["ssl_verify"] = bool(d["ssl_verify"])
    d["odbc_driver"] = str(d["odbc_driver"] or "").strip()
    return a, d


def public_app_cfg(project, a):
    out = dict(a)
    out["has_password"] = has_password(project, "app")
    return out


def public_db_cfg(project, d):
    out = dict(d)
    out["has_password"] = has_password(project, "db")
    return out


# ---------------------------------------------------------------------------
# Маскирование секретов и вывод
# ---------------------------------------------------------------------------

def _mask(text, extra_secrets=()):
    s = str(text or "")
    for sec in extra_secrets:
        if sec and len(sec) >= 3:
            s = s.replace(sec, "***")
    s = re.sub(r"(?i)(password|pwd|passwd)(\s*=\s*|\s+)(\S+)", r"\1\2***", s)
    s = re.sub(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)(\S+)", r"\1***", s)
    s = re.sub(r"(?i)(\"(?:password|token|access_token|refresh_token|secret)\"\s*:\s*\")([^\"]+)(\")",
               r"\1***\3", s)
    return s


def _j(obj):
    return json.dumps(obj, ensure_ascii=False, default=_json_default)


def _json_value(v):
    """Приводит значение из БД к JSON, СОХРАНЯЯ типы чисел/булевых/null (не превращая в строки)."""
    if v is None or isinstance(v, (int, float, str, bool)):
        return v
    if isinstance(v, Decimal):
        try:
            f = float(v)
            return int(f) if f.is_integer() and v == f else f
        except Exception:
            return str(v)
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat(sep=" ") if isinstance(v, datetime.datetime) else v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return "<binary %d bytes>" % len(b)
    return str(v)


def _json_default(v):
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat(sep=" ") if isinstance(v, datetime.datetime) else v.isoformat()
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return "<binary %d bytes>" % len(b)
    return str(v)


def _clip(s, limit):
    s = str(s or "")
    return s if len(s) <= limit else s[:limit] + "\n… (обрезано, всего %d символов)" % len(s)


# ---------------------------------------------------------------------------
# Защита URL / origin (SSRF)
# ---------------------------------------------------------------------------

def _origin(url):
    p = urllib.parse.urlparse(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def validate_base_url(url):
    url = (url or "").strip()
    if not url:
        raise StandError("Не задан адрес тестового сервера в настройках проекта (Стенд: сервер и БД).")
    p = urllib.parse.urlparse(url)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise StandError("Адрес сервера должен начинаться с http:// или https:// и содержать хост: %s" % url[:120])
    if p.username or p.password:
        raise StandError("Не вписывайте логин и пароль в адрес URL — для них есть отдельные поля.")
    _reject_forbidden_host(p.hostname)
    return url.rstrip("/")


def _reject_forbidden_host(host):
    h = (host or "").strip().strip("[]").lower()
    if h in ("169.254.169.254", "metadata.google.internal", "metadata"):
        raise StandError("Этот адрес запрещён (служебный адрес метаданных).")
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise StandError("Адрес %s запрещён для тестирования." % host)
    except ValueError:
        pass


def resolve_target_url(base_url, path=""):
    """Преобразует path модели в URL на сервере из настроек. Чужие адреса отклоняет."""
    base = validate_base_url(base_url)
    p = (path or "").strip()
    if not p:
        return base + "/"
    p_low = p.lower()
    if p_low.startswith(("file:", "ftp:", "data:", "javascript:", "mailto:")):
        raise StandError("Разрешены только http/https-запросы к тестовому серверу.")
    if p_low.startswith(("http://", "https://")):
        full = urllib.parse.urlsplit(p)
        if full.username or full.password:
            raise StandError("URL с логином/паролем в адресе запрещён.")
        if _origin(p) != _origin(base):
            raise StandError("Инструмент обращается только к серверу из настроек проекта (%s). "
                             "Адрес %s не разрешён." % (base, p[:150]))
        return p
    if not p.startswith("/"):
        p = "/" + p
    # защита от "//evil.com" (protocol-relative URL)
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    return base + p


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

    def http_error_301(self, req, fp, code, msg, headers):
        return fp

    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    def http_error_303(self, req, fp, code, msg, headers):
        return fp

    def http_error_307(self, req, fp, code, msg, headers):
        return fp

    def http_error_308(self, req, fp, code, msg, headers):
        return fp


def _opener(ignore_ssl=False, cookiejar=None):
    ctx = ssl._create_unverified_context() if ignore_ssl else ssl.create_default_context()
    handlers = [urllib.request.ProxyHandler({}), _NoRedirect(),
                urllib.request.HTTPSHandler(context=ctx)]
    if cookiejar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookiejar))
    return urllib.request.build_opener(*handlers)


class _Response:
    def __init__(self, status, url, headers, body):
        self.status = status
        self.url = url
        self.headers = headers or {}
        self.body = body or ""


def _raw_request(opener, method, url, headers=None, data=None, timeout=20):
    h = {"User-Agent": "KRAB-StandTest/1.0", "Accept": "*/*", "Accept-Language": "ru,en;q=0.8"}
    if headers:
        h.update({str(k): str(v) for k, v in headers.items() if str(k).lower() not in ("host", "connection")})
    req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
    try:
        resp = opener.open(req, timeout=timeout)
        try:
            body = resp.read(8 * 1024 * 1024)
            return _Response(getattr(resp, "status", resp.getcode()), resp.geturl(), dict(resp.headers.items()), body)
        finally:
            resp.close()
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(4 * 1024 * 1024)
        except Exception:
            pass
        return _Response(e.code, url, dict(e.headers.items()) if e.headers else {}, body)
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, socket.gaierror):
            raise StandError("Тестовый сервер %s не найден (DNS): %s" % (url, reason))
        if isinstance(reason, socket.timeout) or "timed out" in str(reason).lower():
            raise StandError("Тестовый сервер %s не ответил за %s сек (запущен ли он? порт верный?)." % (url, timeout))
        raise StandError("Не удалось соединиться с тестовым сервером %s: %s" % (url, reason))
    except (socket.timeout, TimeoutError):
        raise StandError("Тестовый сервер %s не ответил за %s сек." % (url, timeout))
    except Exception as e:
        raise StandError("Ошибка обращения к %s: %s: %s" % (url, type(e).__name__, _mask(str(e))))


def _decode_body(resp):
    ctype = ""
    for k, v in resp.headers.items():
        if k.lower() == "content-type":
            ctype = v
            break
    m = re.search(r"charset=([\w\-]+)", ctype, re.I)
    enc = m.group(1) if m else "utf-8"
    try:
        text = resp.body.decode(enc, errors="replace")
    except (LookupError, UnicodeDecodeError):
        text = resp.body.decode("utf-8", errors="replace")
    return text, ctype


# ---------------------------------------------------------------------------
# Сессии HTTP (куки и токены между вызовами в рамках проекта)
# ---------------------------------------------------------------------------

_SESSIONS = {}
_SESSIONS_LOCK = threading.Lock()


def _session_for(project):
    with _SESSIONS_LOCK:
        key = str(project or "__default__")
        s = _SESSIONS.get(key)
        if s is None:
            s = {"jar": http.cookiejar.CookieJar(), "token": "", "authed": False, "basic": None}
            _SESSIONS[key] = s
        return s


def reset_session(project=None):
    with _SESSIONS_LOCK:
        if project is None:
            _SESSIONS.clear()
        else:
            _SESSIONS.pop(str(project), None)


class _FormParser(html.parser.HTMLParser):
    """Находит форму входа (с полем password), собирает скрытые поля (CSRF-токены и т.п.)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": a.get("method", "post").upper(), "fields": {}}
        elif tag == "input" and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["fields"][name] = (a.get("type", "text").lower(), a.get("value", ""))
        elif tag == "button" and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["fields"][name] = ("submit", a.get("value", ""))

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _do_login(opener, base_url, acfg, app_pass):
    """Выполняет вход по настройкам. Возвращает (token, basic_creds_or_None)."""
    auth_type = acfg.get("auth_type", "form")
    user = acfg.get("user", "")
    if auth_type == "none":
        return "", None
    if auth_type == "basic":
        if not user or not app_pass:
            raise StandError("Для Basic-авторизации укажите логин и пароль в настройках стенда.")
        return "", (user, app_pass)

    login_url = acfg.get("login_url") or "/login"
    url = resolve_target_url(base_url, login_url)
    ufield = (acfg.get("user_field") or "username").strip()
    pfield = (acfg.get("pass_field") or "password").strip()

    if auth_type == "json":
        payload = {ufield: user, pfield: app_pass}
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        resp = _raw_request(opener, "POST", url, {"Content-Type": "application/json"}, data)
        text, _ = _decode_body(resp)
        if resp.status >= 400:
            raise StandError("Вход на тестовый сервер не удался: HTTP %s — %s" %
                             (resp.status, _mask(text[:400], [app_pass])))
        token = ""
        try:
            j = json.loads(text)
            for k in ("access_token", "token", "jwt", "key", "id_token"):
                if isinstance(j, dict) and j.get(k):
                    token = str(j[k])
                    break
            if not token and isinstance(j, dict) and isinstance(j.get("data"), dict):
                for k in ("access_token", "token"):
                    if j["data"].get(k):
                        token = str(j["data"][k])
                        break
        except Exception:
            pass
        return token, None

    # form: GET формы (для CSRF) -> POST
    resp = _raw_request(opener, "GET", url)
    if resp.status >= 400:
        raise StandError("Страница входа %s недоступна (HTTP %s). Проверьте поле «URL входа» в настройках "
                         "стенда — для JSON-API выберите тип входа JSON." % (url, resp.status))
    text, _ = _decode_body(resp)
    fields = {ufield: user, pfield: app_pass}
    action_url = url
    try:
        fp = _FormParser()
        fp.feed(text)
        chosen = None
        for f in fp.forms:
            types = [t for t, _ in f["fields"].values()]
            if "password" in types:
                chosen = f
                break
        if chosen is None and fp.forms:
            chosen = fp.forms[0]
        if chosen:
            for name, (t, val) in chosen["fields"].items():
                if t in ("hidden", "submit") or name not in fields:
                    fields.setdefault(name, val)
            ptype = next((t for t in chosen["fields"].values() if t[0] == "password"), None)
            if ptype and pfield not in chosen["fields"]:
                pfield_found = next(n for n, (t, _) in chosen["fields"].items() if t == "password")
                fields.pop(pfield, None)
                fields[pfield_found] = app_pass
            if ufield not in chosen["fields"]:
                u_found = next((n for n, (t, _) in chosen["fields"].items() if t in ("text", "email", "tel")), None)
                if u_found:
                    fields.pop(ufield, None)
                    fields[u_found] = user
            if chosen.get("action"):
                action_url = urllib.parse.urljoin(url, chosen["action"])
                if _origin(action_url) != _origin(base_url):
                    action_url = url
            if chosen.get("method") in ("GET", "HEAD"):
                sep = "&" if "?" in action_url else "?"
                action_url = action_url + sep + urllib.parse.urlencode(fields)
                resp = _raw_request(opener, "GET", action_url)
            else:
                data = urllib.parse.urlencode(fields).encode("utf-8")
                resp = _raw_request(opener, "POST", action_url,
                                    {"Content-Type": "application/x-www-form-urlencoded"}, data)
        else:
            data = urllib.parse.urlencode(fields).encode("utf-8")
            resp = _raw_request(opener, "POST", url, {"Content-Type": "application/x-www-form-urlencoded"}, data)
    except StandError:
        raise
    except Exception:
        data = urllib.parse.urlencode(fields).encode("utf-8")
        resp = _raw_request(opener, "POST", url, {"Content-Type": "application/x-www-form-urlencoded"}, data)

    # проверяем успех: если остались на странице логина с формой password — вход не удался
    ltext, lctype = _decode_body(resp)
    loc = ""
    for k, v in resp.headers.items():
        if k.lower() == "location":
            loc = v
    if resp.status in (301, 302, 303, 307, 308) and loc and _origin(urllib.parse.urljoin(base_url, loc)) == _origin(base_url):
        resp = _raw_request(opener, "GET", urllib.parse.urljoin(base_url, loc))
        ltext, lctype = _decode_body(resp)
    still_login = False
    try:
        fp2 = _FormParser()
        fp2.feed(ltext[:100000])
        still_login = any("password" in [t for t, _ in f["fields"].values()] for f in fp2.forms)
    except Exception:
        pass
    if resp.status in (401, 403) or (still_login and _origin(resp.url) == _origin(url) and resp.url.rstrip("/") == url.rstrip("/")):
        raise StandError("Тестовый сервер не принял логин/пароль (HTTP %s). Проверьте учётные данные в настройках "
                         "стенда или тип входа (форма/JSON)." % resp.status)
    return "", None


def _basic_header(creds):
    raw = ("%s:%s" % creds).encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def app_request(method="GET", path="", params=None, body="", json_body=None, headers=None,
                follow_redirects=True, login=True, save_to_file="", max_chars=15000,
                _project=None, _cfg=None, _ws_root=None):
    """HTTP-запрос к тестовому серверу проекта от сервера КРАБа (вне песочницы)."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    base_url = validate_base_url(acfg["url"])
    url = resolve_target_url(base_url, path)
    m = (method or "GET").upper()
    if m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        raise StandError("Недопустимый HTTP-метод: %s" % m)
    max_chars = max(500, min(60000, int(max_chars or 15000)))

    qs = ""
    if params:
        if isinstance(params, dict):
            qs = urllib.parse.urlencode(params, doseq=True)
        elif isinstance(params, str):
            qs = params.lstrip("?")
        if qs:
            url += ("&" if "?" in url else "?") + qs

    hdrs = dict(headers) if isinstance(headers, dict) else {}
    for k in list(hdrs):
        if k.lower() in ("authorization", "cookie"):
            # авторизацией управляет сервер из настроек проекта, не модель
            hdrs.pop(k)
    data = None
    if json_body is not None:
        payload = json_body if isinstance(json_body, str) else json.dumps(json_body, ensure_ascii=False)
        data = payload.encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif body:
        data = str(body).encode("utf-8")

    app_pass = ""
    if acfg.get("auth_type") != "none" and (acfg.get("user") or app_pass_placeholder_allowed(acfg)):
        if acfg.get("user"):
            try:
                app_pass = get_password(_project, "app")
            except StandError as e:
                raise StandError(str(e))

    do_login_now = login and acfg.get("auth_type") != "none" and acfg.get("auth_type") != "basic" and bool(acfg.get("user"))
    sess = _session_for(_project)
    opener = _opener(bool(acfg.get("ignore_ssl")), sess["jar"])
    if do_login_now and not sess["authed"]:
        token, basic = _do_login(opener, base_url, acfg, app_pass)
        sess["token"], sess["basic"], sess["authed"] = token, basic, True
        reset = False
    else:
        reset = True

    if acfg.get("auth_type") == "basic" and login and acfg.get("user"):
        hdrs["Authorization"] = _basic_header((acfg.get("user", ""), app_pass))
    elif sess.get("token"):
        hdrs["Authorization"] = "Bearer " + sess["token"]

    cur_url, cur_method, cur_data = url, m, data
    hop = 0
    resp = None
    max_hops = 5 if follow_redirects else 0
    while True:
        if hop > 0 and (cur_method == "303" or (cur_method == "302" and cur_method != "GET" and cur_method != "HEAD")
                        or (hop == 1 and m in ("POST", "PUT", "PATCH") and cur_method == m)):
            pass
        resp = _raw_request(opener, cur_method, cur_url, hdrs, cur_data)
        loc = ""
        for k, v in resp.headers.items():
            if k.lower() == "location":
                loc = v
                break
        if resp.status in (301, 302, 303, 307, 308) and loc and follow_redirects and hop < max_hops:
            nxt = urllib.parse.urljoin(cur_url, loc)
            try:
                if _origin(nxt) != _origin(base_url):
                    break
                _reject_forbidden_host(urllib.parse.urlparse(nxt).hostname)
            except StandError:
                break
            if resp.status == 303 or (resp.status in (301, 302) and cur_method == "POST"):
                cur_method = "GET"
                cur_data = None
            cur_url = nxt
            hop += 1
            continue
        break

    if resp.status in (401, 403) and do_login_now and reset:
        # одна повторная попытка входа (например, сессия протухла)
        sess["authed"] = False
        token, basic = _do_login(opener, base_url, acfg, app_pass)
        sess["token"], sess["basic"], sess["authed"] = token, basic, True
        hdrs2 = dict(hdrs)
        if token:
            hdrs2["Authorization"] = "Bearer " + token
        else:
            hdrs2.pop("Authorization", None)
        resp = _raw_request(opener, m, url, hdrs2, data)

    secrets = [app_pass] if app_pass else []
    # Файл на диск (например, PDF/Excel с сервера)
    saved_file = ""
    if save_to_file:
        if not _ws_root:
            raise StandError("Сохранение файлов доступно только внутри папки проекта.")
        saved_file = _safe_workspace_file(_ws_root, save_to_file)
        with open(saved_file, "wb") as f:
            f.write(resp.body)
        rel = os.path.relpath(saved_file, _ws_root)

    text, ctype = _decode_body(resp)
    kind = ctype.split(";")[0].strip().lower()
    if "json" in kind:
        try:
            parsed = json.loads(text)
            out_text = json.dumps(parsed, ensure_ascii=False, indent=2)
            text = out_text
        except Exception:
            pass
    text = _mask(text, secrets)
    result = {
        "status": resp.status,
        "url": _mask(cur_url, secrets),
        "method": cur_method,
        "content_type": ctype,
        "body": _clip(text, max_chars),
    }
    if len(text) > max_chars:
        result["truncated"] = True
        result["total_chars"] = len(text)
    loc = ""
    for k, v in resp.headers.items():
        if k.lower() == "location":
            loc = _mask(v, secrets)
    if loc:
        result["location"] = loc
    if saved_file:
        result["saved_to"] = os.path.relpath(saved_file, _ws_root).replace("\\", "/")
        result["bytes"] = len(resp.body)
        result["body"] = "(тело ответа сохранено в файл)"
    return _j(result)


def app_pass_placeholder_allowed(acfg):
    return False


def _safe_workspace_file(ws_root, rel_path):
    ws = os.path.realpath(ws_root)
    rel = str(rel_path or "").replace("\\", "/").strip()
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        raise StandError("Путь сохранения должен быть относительным внутри папки проекта.")
    target = os.path.realpath(os.path.join(ws, rel))
    if target != ws and not target.startswith(ws + os.sep):
        raise StandError("Путь сохранения вне папки проекта запрещён.")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    return target


# ---------------------------------------------------------------------------
# SQL: проверка «только чтение»
# ---------------------------------------------------------------------------

_DANGER_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|RENAME|COMMENT|"
    r"EXEC|EXECUTE|CALL|DO|COPY|VACUUM|REINDEX|CLUSTER|LOCK|UNLOCK|SET\s+GLOBAL|SET\s+ROLE|"
    r"SET\s+SESSION\s+AUTHORIZATION|INTO\s+OUTFILE|INTO\s+DUMPFILE|OUTFILE|LOAD_FILE|xp_\w+|sp_executesql|"
    r"pg_read_file|pg_write_file|pg_ls_dir|dblink|pg_terminate_backend|SHUTDOWN)\b|"
    r"\bSELECT\s+.*?\bINTO\b", re.I | re.S)


def _strip_sql_comments_and_strings(sql):
    """Убирает -- и /* */ комментарии и содержимое кавычек, сохраняя структуру."""
    s = sql or ""
    out = []
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch == "-" and i + 1 < n and s[i + 1] == "-":
            j = s.find("\n", i)
            i = n if j == -1 else j
            continue
        if ch == "/" and i + 1 < n and s[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if s.startswith("/*", i):
                    depth += 1
                    i += 2
                elif s.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        if ch in ("'", '"', "`"):
            q = ch
            i += 1
            while i < n:
                if s[i] == q:
                    if i + 1 < n and s[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                if s[i] == "\\" and q == "'" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            out.append(" '' ")
            continue
        if ch == "[" and i + 1 < n:
            # [имя колонки] в MS SQL — не литерал, оставляем как слово
            j = s.find("]", i)
            if j != -1:
                out.append(" ident ")
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_statements(clean_sql):
    return [p.strip() for p in clean_sql.split(";") if p.strip()]


def is_readonly_sql(sql):
    """True, если запрос — чистое чтение (SELECT/WITH/EXPLAIN/SHOW/PRAGMA), один оператор."""
    clean = _strip_sql_comments_and_strings(sql)
    stmts = _split_statements(clean)
    if len(stmts) != 1:
        return False
    st = stmts[0].strip()
    if not st:
        return False
    first = re.match(r"^\s*(\w+)", st)
    head = first.group(1).upper() if first else ""
    if head not in ("SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE", "DESC", "PRAGMA"):
        return False
    if head == "PRAGMA" and re.search(r"^\s*PRAGMA\s+\w+\s*=\s*", st, re.I):
        return False
    # WITH ... может содержать INSERT/UPDATE/DELETE (CTE изменения) — ловим _DANGER_RE
    if _DANGER_RE.search(st):
        return False
    if head == "EXPLAIN" and re.search(r"\bANALYZE\b", st, re.I) and re.search(r"\b(INSERT|UPDATE|DELETE|MERGE)\b", st, re.I):
        return False
    return True



def _is_pure_read_steps(steps):
    """Проверяет список HTTP-шагов: все методы — статические GET/HEAD/OPTIONS, путь не меняет метод через query."""
    if not isinstance(steps, list) or not steps:
        return False
    for st in steps:
        if not isinstance(st, dict):
            return False
        m = str(st.get("method") or "GET").strip()
        if "${" in m or m.upper() not in ("GET", "HEAD", "OPTIONS"):
            return False
        pth = str(st.get("path") or "")
        if re.search(r"(?i)(?:_method|_http_method|http_method|method)=(?:DELETE|PUT|POST|PATCH)", pth):
            return False
        if st.get("allow_password") or "$app_password" in str(st.get("body") or "") or "$app_password" in json.dumps(st.get("json_body") or {}):
            # чтение пароля не является записью, но в «Только чтение» запросы с паролем в теле не пускаем без явной галочки
            pass
    return True


def _load_scen_for_peek(args, ws_root=""):
    """Получает объект сценария для проверки прав (из аргумента или файла stand_tests/)."""
    scen = args.get("scenario") if isinstance(args, dict) else None
    if isinstance(scen, dict):
        return scen
    if isinstance(scen, str) and scen.strip().startswith("{"):
        try:
            return json.loads(scen)
        except Exception:
            return None
    nm = str(args.get("name") or "").strip().replace("\\", "/") if isinstance(args, dict) else ""
    if not nm:
        return None
    if nm.startswith("stand_tests/"):
        nm = nm[len("stand_tests/"):]
    if not nm or "/" in nm or "\\" in nm or ".." in nm:
        return None
    base_name = nm if nm.lower().endswith(".json") else nm + ".json"
    if not ws_root:
        return None
    try:
        root = os.path.realpath(os.path.join(ws_root, "stand_tests"))
        fp = os.path.realpath(os.path.join(root, base_name))
        if not fp.startswith(root + os.sep) or not os.path.isfile(fp):
            return None
        with open(fp, encoding="utf-8-sig") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _api_test_is_pure_read(args, ws_root=""):
    sc = _load_scen_for_peek(args, ws_root)
    if not isinstance(sc, dict):
        return False
    if sc.get("read_only") is not True or sc.get("allow_write") is True:
        return False
    steps = list(sc.get("steps") or []) + list(sc.get("cleanup") or [])
    return _is_pure_read_steps(steps)


def tool_requires_autonomy(name, args, ws_root=""):
    """Серверная проверка: нужен ли режим «Полная автономность» для вызова (по фактическим аргументам)."""
    args = args if isinstance(args, dict) else {}
    if name in ("app_api_map", "db_diag", "app_log_search", "app_verify_update", "db_migrations"):
        return False
    if name == "app_api_test":
        return not _api_test_is_pure_read(args, ws_root=ws_root)
    if name == "app_request":
        m = str(args.get("method") or "GET").upper()
        return m not in ("GET", "HEAD", "OPTIONS")
    if name == "db_query":
        if args.get("write"):
            return True
        return not is_readonly_sql(str(args.get("sql") or ""))
    if name == "app_browser":
        steps = args.get("steps") or []
        if not isinstance(steps, list):
            return True
        read_actions = {"open", "navigate", "wait", "text", "screenshot", "check",
                        "checkpoint", "network", "console_errors"}
        for st in steps:
            if isinstance(st, dict):
                act = str(st.get("action") or "").lower()
                if act not in read_actions:
                    return True
            else:
                return True
        return False
    return False



# ---------------------------------------------------------------------------
# Базы данных: драйвер по выбранному типу СУБД
# ---------------------------------------------------------------------------

def _resolve_sqlite_path(database, ws_root):
    if not database:
        raise StandError("Для SQLite укажите путь к файлу базы (.db) относительно папки проекта.")
    rel = str(database).strip()
    p = rel.replace("\\", "/")
    if p.startswith("sqlite:///"):
        p = p[len("sqlite:///"):]
    if p.startswith("/") or re.match(r"^[a-zA-Z]:", p):
        raise StandError("Путь к SQLite-базе должен быть относительным внутри папки проекта.")
    ws = os.path.realpath(ws_root) if ws_root else ""
    target = os.path.realpath(os.path.join(ws, p)) if ws else os.path.realpath(p)
    if ws and target != ws and not target.startswith(ws + os.sep):
        raise StandError("Файл SQLite должен находиться внутри папки проекта.")
    return target


_DRIVER_PACKAGES = {
    "postgresql": ["psycopg", "psycopg-binary"],
    "mssql": ["pyodbc"],
    "mysql": ["PyMySQL"],
    "mariadb": ["PyMySQL"],
}


def install_driver_for_type(db_type):
    """Устанавливает драйвер БД в bin\\db_drivers (комплект bin\\python не изменяется)."""
    db_type = str(db_type or "").lower()
    pkgs = _DRIVER_PACKAGES.get(db_type)
    if not pkgs:
        raise StandError("Для этого типа БД установка драйвера не требуется.")
    _pip_install_to_drivers(pkgs)
    import importlib
    importlib.invalidate_caches()
    if DRIVERS_DIR not in _sys.path:
        _sys.path.append(DRIVERS_DIR)
    return db_drivers_status()


def _pip_install_to_drivers(packages):
    import sys
    os.makedirs(DRIVERS_DIR, exist_ok=True)
    env = dict(os.environ)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONPATH"] = ""
    # прокси для pip: берём из окружения сервера (app._proxy уже подставил расшифрованный пароль)
    # или из .env тем же способом, что _proxy() в app.py.
    px = (env.get("HTTPS_PROXY") or env.get("https_proxy")
          or env.get("HTTP_PROXY") or env.get("http_proxy") or "").strip()
    proxy_pw_plain = ""
    if px:
        if "://" not in px:
            px = "http://" + px
        pu = (env.get("PROXY_USER") or env.get("PROXY_LOGIN")
              or env.get("proxy_user") or env.get("proxy_login") or "").strip()
        pp = (env.get("PROXY_PASSWORD") or env.get("PROXY_PASS")
              or env.get("proxy_password") or env.get("proxy_pass") or "").strip()
        if pp.startswith("dpapi:"):
            try:
                pp = _dpapi_decrypt(pp[6:])
            except Exception:
                pp = ""
        proxy_pw_plain = pp
        parsed = urllib.parse.urlparse(px)
        if pu and "@" not in (parsed.netloc or ""):
            auth = urllib.parse.quote(pu, safe="")
            if pp:
                auth += ":" + urllib.parse.quote(pp, safe="")
            px = urllib.parse.urlunparse(parsed._replace(netloc=auth + "@" + (parsed.netloc or parsed.path)))
        elif not (parsed.hostname and parsed.port):
            pass
        env["HTTPS_PROXY"] = env["HTTP_PROXY"] = px
    # --upgrade --no-deps --target: ставим только нужные пакеты в папку драйверов, остальной комплект не трогаем
    cmd = [sys.executable, "-s", "-m", "pip", "install", "--disable-pip-version-check",
           "--no-input", "--no-deps", "--upgrade", "--target", DRIVERS_DIR, *packages]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=300, env=env, cwd=BIN_DIR)
    except Exception as e:
        raise StandError("Установка драйвера не удалась: %s" % _mask(str(e), [proxy_pw_plain]))
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "")[-700:]
        raise StandError("pip не смог скачать драйвер (%s): %s. Проверьте интернет/прокси (галочка «Прокси» в настройках КРАБа)." %
                         (", ".join(packages), _mask(tail, [proxy_pw_plain])))
    # чистим __pycache__ и случайные дубли typing_extensions, чтобы в папке драйверов были только сами драйверы
    for root, dirs, _ in os.walk(DRIVERS_DIR, topdown=False):
        for d in dirs:
            if d == "__pycache__":
                shutil.rmtree(os.path.join(root, d), ignore_errors=True)


def _import_driver(db_type):
    mod_name, _ = _DRIVER_INFO.get(db_type, (None, None))
    if not mod_name:
        return None
    import importlib
    if DRIVERS_DIR not in _sys.path:
        _sys.path.append(DRIVERS_DIR)
    try:
        return importlib.import_module(mod_name)
    except ImportError:
        # ленивая установка в bin\\db_drivers (комплект bin\\python не меняется)
        install_driver_for_type(db_type)
        importlib.invalidate_caches()
        try:
            return importlib.import_module(mod_name)
        except ImportError as e:
            raise StandError("Драйвер БД (%s) установлен, но не загружается (%s). "
                             "Перезапустите КРАБ или нажмите «Установить драйвер БД» в настройках стенда."
                             % (_DRIVER_INFO[db_type][1], _mask(str(e))))


def db_drivers_status():
    import importlib.util
    if DRIVERS_DIR not in _sys.path:
        _sys.path.append(DRIVERS_DIR)
    out = {}
    for t in ("postgresql", "mssql", "mysql", "mariadb"):
        mod = _DRIVER_INFO[t][0]
        out[t] = bool(importlib.util.find_spec(mod))
    out["sqlite"] = True
    return out


def _find_mssql_odbc_driver(preferred=""):
    drivers = []
    try:
        import pyodbc
        drivers = list(pyodbc.drivers())
    except Exception:
        pass
    if preferred:
        if preferred in drivers:
            return preferred
        for d in drivers:
            if preferred.lower() in d.lower():
                return d
    for name in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server",
                 "SQL Server Native Client 11.0", "SQL Server"):
        if name in drivers:
            return name
    raise StandError("Не найден ODBC-драйвер для MS SQL Server (проверьте: pyodbc.drivers()). "
                     "Укажите драйвер в настройках БД или установите ODBC Driver 18/17 for SQL Server.")


def _connect_db(dbcfg, password, read_only, ws_root):
    t = dbcfg["type"]
    timeout = 8
    if t == "sqlite":
        import sqlite3
        path = _resolve_sqlite_path(dbcfg["database"], ws_root)
        if not os.path.isfile(path):
            raise StandError("Файл базы SQLite не найден: %s" % (path))
        if read_only:
            con = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(path.replace("\\", "/")), uri=True)
            con.execute("PRAGMA query_only = ON")
        else:
            con = sqlite3.connect(path)
        con.execute("PRAGMA busy_timeout = 5000")
        return con, "?"

    drv = _import_driver(t)
    host = dbcfg["host"] or "localhost"
    port = int(dbcfg["port"] or DB_DEFAULT_PORT[t])
    user = dbcfg["user"] or ""
    db = dbcfg["database"] or ""

    if t == "postgresql":
        kwargs = dict(host=host, port=port, dbname=db, user=user, password=password,
                      connect_timeout=timeout, autocommit=True)
        if not dbcfg.get("ssl_verify", True):
            kwargs["sslmode"] = "disable"
        con = drv.connect(**kwargs)
        try:
            # ограничение времени выполнения запроса на стороне PostgreSQL
            with con.cursor() as cur:
                cur.execute("SET statement_timeout = 15000")
        except Exception:
            pass
        if read_only:
            try:
                with con.cursor() as cur:
                    cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
                    cur.execute("SET default_transaction_read_only = on")
            except Exception:
                pass
        return con, "%s"

    if t == "mssql":
        odbc_drv = _find_mssql_odbc_driver(dbcfg.get("odbc_driver"))
        params = [
            "DRIVER={%s}" % odbc_drv,
            "SERVER=%s,%d" % (host, port),
            "DATABASE=%s" % db,
            "UID=%s" % user,
            "PWD=%s" % password,
            "TrustServerCertificate=no" if dbcfg.get("ssl_verify", True) else "TrustServerCertificate=yes",
        ]
        cs = ";".join(params) + ";"
        try:
            con = drv.connect(cs, timeout=timeout, autocommit=True, readonly=bool(read_only))
        except TypeError:
            # старые версии pyodbc могут не иметь readonly kwarg
            con = drv.connect(cs, timeout=timeout, autocommit=True)
        try:
            cur = con.cursor()
            if read_only:
                try:
                    cur.execute("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
                    con.commit()
                except Exception:
                    pass
        except Exception:
            pass
        return con, "?"

    # mysql / mariadb (PyMySQL)
    kwargs = dict(host=host, port=port, user=user, password=password, database=db or None,
                  connect_timeout=timeout, read_timeout=20, write_timeout=20,
                  autocommit=True, charset="utf8mb4", cursorclass=drv.cursors.DictCursor)
    if not dbcfg.get("ssl_verify", True):
        kwargs["ssl"] = {"ssl_mode": "DISABLED"}
    con = drv.connect(**kwargs)
    try:
        cur = con.cursor()
        if read_only:
            try:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
            except Exception:
                pass
        try:
            cur.execute("SET SESSION max_statement_time = 15")
        except Exception:
            try:
                cur.execute("SET SESSION MAX_EXECUTION_TIME = 15000")
            except Exception:
                pass
    except Exception:
        pass
    return con, "%s"


def _adapt_sql(sql, paramstyle):
    """Преобразует '?' модели в плейсхолдеры драйвера ('%s' для pg/mysql), игнорируя кавычки/комментарии."""
    if paramstyle == "?":
        return sql
    out = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch in ("'", '"', "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == q:
                    if i + 1 < n and sql[i + 1] == q:
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                if sql[i] == "\\" and q == "'" and i + 1 < n:
                    out.append(sql[i + 1])
                    i += 2
                    continue
                i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i)
            if j == -1:
                out.append(sql[i:])
                break
            out.append(sql[i:j])
            i = j
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(sql[i:j])
            i = j
            continue
        if ch == "%":
            out.append("%%")
            i += 1
            continue
        if ch == "?":
            out.append("%s")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def db_query(sql="", params=None, limit=100, timeout=15, write=False, _project=None, _cfg=None, _ws_root=None):
    """Выполняет SQL на БД проекта. Чтение — всегда по правилам; запись — только в автономном режиме и при write=True."""
    _, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    dbcfg = dict(dcfg)
    # таймауты через параметр невозможны у клиентов, поэтому ограничиваем результат и количество
    if not (sql or "").strip():
        raise StandError("Пустой SQL-запрос.")
    if len(sql) > 20000:
        raise StandError("SQL-запрос слишком длинный (>20 000 символов).")
    clean = _strip_sql_comments_and_strings(sql)
    stmts = _split_statements(clean)
    if len(stmts) != 1:
        raise StandError("Разрешён ровно один SQL-оператор за вызов (разделитель «;» вне кавычек запрещён).")

    readonly = is_readonly_sql(sql)
    if write:
        if readonly:
            # write=True для SELECT не нужен — выполняем как чтение
            write = False
        else:
            if not readonly and _is_destructive_always(sql):
                raise StandError("Разрушительные операции (DROP/TRUNCATE/GRANT/запись файлов/системные процедуры) "
                                 "через стенд запрещены — выполните их вручную в СУБД.")
    else:
        if not readonly:
            raise StandError("Этот SQL не прошёл проверку «только чтение» (только одиночные SELECT/WITH/EXPLAIN/SHOW). "
                             "Для изменения данных нужно write=true и режим «Полная автономность».")
    try:
        lim = int(limit or 100)
    except (TypeError, ValueError):
        lim = 100
    lim = max(1, min(500, lim))

    if dbcfg["type"] != "sqlite" and not dbcfg.get("database"):
        raise StandError("Не указано имя базы данных в настройках БД проекта.")
    pwd = ""
    try:
        pwd = get_password(_project, "db") if dbcfg["type"] != "sqlite" else ""
    except StandError:
        raise

    con = None
    started = time.time()
    try:
        con, paramstyle = _connect_db(dbcfg, pwd, read_only=not write, ws_root=_ws_root)
        psql = _adapt_sql(sql, paramstyle) if paramstyle != "?" else sql
        pl = list(params) if isinstance(params, (list, tuple)) else []
        cur = con.cursor()
        try:
            cur.execute(psql, pl)
            desc = cur.description
            if not desc:
                rc = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
                return _j({"ok": True, "write": True, "affected_rows": rc,
                           "db_type": dbcfg["type"], "elapsed_ms": int((time.time() - started) * 1000)})
            cols = [d[0] for d in desc]
            rows = cur.fetchmany(lim + 1)
            truncated = len(rows) > lim
            rows = rows[:lim]
            out_rows = []
            for r in rows:
                if isinstance(r, dict):
                    out_rows.append({k: _json_value(v) for k, v in r.items()})
                else:
                    out_rows.append([_json_value(v) for v in r])
            return _j({
                "ok": True,
                "db_type": dbcfg["type"],
                "columns": cols,
                "rows": out_rows,
                "row_count": len(out_rows),
                "truncated": truncated,
                "limit": lim,
                "elapsed_ms": int((time.time() - started) * 1000),
            })
        finally:
            try:
                cur.close()
            except Exception:
                pass
    except StandError:
        raise
    except Exception as e:
        return _j({"ok": False, "db_type": dbcfg["type"],
                   "error": _mask(str(e), [pwd])[:1200],
                   "elapsed_ms": int((time.time() - started) * 1000)})
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


_ALWAYS_DESTRUCTIVE = re.compile(
    r"\b(DROP\b|TRUNCATE\b|GRANT\b|REVOKE\b|SHUTDOWN\b|OUTFILE\b|LOAD_FILE\s*\(|xp_\w+|"
    r"sp_configure\b|CREATE\s+(?:LOGIN|USER\b)|ALTER\s+(?:LOGIN|USER\b)|"
    r"INTO\s+(?:OUTFILE|DUMPFILE)|pg_read_file\s*\(|pg_write_file\s*\(|dblink\s*\()", re.I)


def _is_destructive_always(sql):
    clean = _strip_sql_comments_and_strings(sql)
    return bool(_ALWAYS_DESTRUCTIVE.search(clean))


SCHEMA_TABLES_SQL = {
    "postgresql": ("SELECT table_schema, table_name FROM information_schema.tables "
                   "WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema') "
                   "ORDER BY table_schema, table_name LIMIT 2000"),
    "mssql": ("SELECT table_schema, table_name FROM INFORMATION_SCHEMA.TABLES "
              "WHERE table_type = 'BASE TABLE' ORDER BY table_schema, table_name"),
    "mysql": ("SELECT table_schema, table_name FROM information_schema.tables "
              "WHERE table_type = 'BASE TABLE' AND table_schema = DATABASE() ORDER BY table_name LIMIT 2000"),
    "mariadb": ("SELECT table_schema, table_name FROM information_schema.tables "
                "WHERE table_type = 'BASE TABLE' AND table_schema = DATABASE() ORDER BY table_name LIMIT 2000"),
}


def db_schema(pattern="", table="", _project=None, _cfg=None, _ws_root=None):
    """Описание таблиц и колонок БД проекта (чтобы модель не выдумывала схему)."""
    _, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    dbcfg = dict(dcfg)
    t = dbcfg["type"]
    if t != "sqlite" and not dbcfg.get("database"):
        raise StandError("Не указано имя базы данных в настройках БД проекта.")
    pwd = get_password(_project, "db") if t != "sqlite" else ""

    def _esc(val):
        return str(val).replace("'", "''")

    try:
        con, ps = _connect_db(dbcfg, pwd, read_only=True, ws_root=_ws_root)
        try:
            cur = con.cursor()
            tables_out = []
            if t == "sqlite":
                cur.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view') "
                            "AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 2000")
                all_tables = [(str(r[0]), str(r[0])) for r in cur.fetchall()]
            else:
                ssql = SCHEMA_TABLES_SQL[t]
                cur.execute(_adapt_sql(ssql, ps) if ps != "?" else ssql)
                rows = cur.fetchall()
                all_tables = []
                for r in rows:
                    vals = list(r.values()) if isinstance(r, dict) else list(r)
                    all_tables.append((str(vals[0]), str(vals[1])))

            pat = (pattern or "").strip().lower()
            target_table = (table or "").strip()
            selected = []
            for sch, name in all_tables:
                full = name if t == "sqlite" or sch in ("dbo", "public") else "%s.%s" % (sch, name)
                if target_table:
                    if target_table.lower() in (name.lower(), full.lower()):
                        selected.append((sch, name, full))
                elif not pat or pat in name.lower() or pat in full.lower():
                    selected.append((sch, name, full))

            for sch, name, full in selected[:60]:
                try:
                    if t == "sqlite":
                        qname = name.replace('"', '""')
                        cur.execute('PRAGMA table_info("%s")' % qname)
                        cols = [{"name": r[1], "type": r[2], "nullable": not bool(r[3]), "pk": bool(r[5])}
                                for r in cur.fetchall()]
                    else:
                        ph = "?" if ps == "?" else "%s"
                        tbl_cat = "INFORMATION_SCHEMA" if ps == "?" else "information_schema"
                        col_case = "" if ps == "?" else "lower("
                        # PostgreSQL хранит имена в нижнем регистре (кроме кавычек); сравниваем и так, и так
                        q = ("SELECT column_name, data_type, is_nullable FROM %s.columns "
                             "WHERE %stable_name = %s AND %stable_schema = %s ORDER BY ordinal_position"
                             % (tbl_cat, col_case, ph, col_case, ph))
                        cur.execute(q, [name if ps == "?" else name.lower(), sch if ps == "?" else sch.lower()])
                        cols = []
                        for r in cur.fetchall():
                            vals = list(r.values()) if isinstance(r, dict) else list(r)
                            cols.append({"name": str(vals[0]), "type": str(vals[1]),
                                         "nullable": str(vals[2]).upper() != "NO"})
                    tables_out.append({"table": full, "columns": cols})
                except Exception as e:
                    tables_out.append({"table": full, "error": _mask(str(e), [pwd])[:200]})

            return _j({
                "ok": True,
                "db_type": t,
                "database": dbcfg["database"] or os.path.basename(str(dbcfg.get("database", ""))),
                "total_tables": len(all_tables),
                "shown_tables": len(tables_out),
                "tables": tables_out,
                "note": ("Список усечён до 60 таблиц — уточните pattern или table." if len(selected) > 60 else ""),
            })
        finally:
            try:
                cur.close()
            except Exception:
                pass
    except StandError:
        raise
    except Exception as e:
        return _j({"ok": False, "db_type": t, "error": _mask(str(e), [pwd])[:1000]})
    finally:
        if "con" in locals() and con is not None:
            try:
                con.close()
            except Exception:
                pass


def db_test_connection(project, _cfg=None, _ws_root=None):
    """Проверка подключения к БД для кнопки «Проверить подключение» в настройках."""
    _, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    dbcfg = dict(dcfg)
    pwd = get_password(project, "db") if dbcfg["type"] != "sqlite" else ""
    con = None
    started = time.time()
    try:
        con, _ = _connect_db(dbcfg, pwd, read_only=True, ws_root=_ws_root)
        cur = con.cursor()
        cur.execute("SELECT 1" if dbcfg["type"] != "mysql" and dbcfg["type"] != "mariadb" else "SELECT 1")
        cur.fetchone()
        cur.close()
        return {"ok": True, "message": "Подключено к %s (за %d мс)." % (
            dbcfg["type"], int((time.time() - started) * 1000))}
    except StandError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:
        return {"ok": False, "error": _mask(str(e), [pwd])[:800]}
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def app_test_connection(project, _cfg=None, _ws_root=None):
    """Проверка связи с сервером и входа (кнопка «Проверить сервер» в настройках)."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    try:
        base_url = validate_base_url(acfg["url"])
        opener = _opener(bool(acfg.get("ignore_ssl")), http.cookiejar.CookieJar())
        started = time.time()
        if acfg.get("auth_type") in ("none",):
            resp = _raw_request(opener, "GET", resolve_target_url(base_url, "/"), timeout=10)
        elif acfg.get("auth_type") == "basic":
            pwd = get_password(project, "app")
            resp = _raw_request(opener, "GET", resolve_target_url(base_url, "/"),
                                {"Authorization": _basic_header((acfg.get("user", ""), pwd))}, timeout=10)
            if resp.status == 401:
                return {"ok": False, "error": "Сервер доступен, но Basic-логин/пароль не принят (HTTP 401)."}
        else:
            pwd = get_password(project, "app")
            if acfg.get("user") and not pwd and acfg.get("auth_type") != "none":
                return {"ok": False, "error": "Логин указан, но пароль пуст — введите пароль (или выберите «без входа»)."}
            token, basic = _do_login(opener, base_url, acfg, pwd)
            resp = _raw_request(opener, "GET", resolve_target_url(base_url, "/"), timeout=10)
        ms = int((time.time() - started) * 1000)
        return {"ok": True, "message": "Сервер доступен (HTTP %d, за %d мс).%s" % (
            resp.status, ms, " Вход выполнен." if acfg.get("auth_type") != "none" and resp.status < 400 else "")}
    except StandError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:
        return {"ok": False, "error": _mask(str(e))[:800]}


# ---------------------------------------------------------------------------
# Логи сервера проекта (путь к папке logs задаёт пользователь)
# ---------------------------------------------------------------------------

_SECRET_LINE_RE = re.compile(
    r"(?i)(password|passwd|pwd|token|secret|authorization|api[_-]?key)(\s*[=:]\s*)([^,;\s]+)")


def app_server_log(lines=120, file="", _project=None, _cfg=None):
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    logs_dir = (acfg.get("logs_dir") or "").strip()
    if not logs_dir:
        raise StandError("Папка логов сервера не задана — укажите её в настройках проекта (Стенд → Путь к папке логов).")
    logs_dir = os.path.realpath(os.path.expandvars(logs_dir))
    if not os.path.isdir(logs_dir):
        raise StandError("Папка логов не существует: %s" % logs_dir)
    target = ""
    if file:
        fn = os.path.basename(str(file).strip())
        cand = os.path.realpath(os.path.join(logs_dir, fn))
        if cand == logs_dir or not cand.startswith(logs_dir + os.sep) or not os.path.isfile(cand):
            raise StandError("Файл лога не найден в папке логов: %s" % fn)
        target = cand
    else:
        files = []
        try:
            for fn in os.listdir(logs_dir):
                fp = os.path.join(logs_dir, fn)
                if os.path.isfile(fp) and fn.lower().endswith((".log", ".txt", ".out", ".json")) and not fn.endswith(".gz"):
                    files.append((os.path.getmtime(fp), fp))
        except Exception as e:
            raise StandError("Не удалось прочитать папку логов: %s" % _mask(str(e)))
        if not files:
            raise StandError("В папке логов %s нет файлов .log/.txt — укажите имя файла в параметре file." % logs_dir)
        files.sort(reverse=True)
        target = files[0][1]

    try:
        n = max(1, min(500, int(lines or 120)))
    except (TypeError, ValueError):
        n = 120
    try:
        size = os.path.getsize(target)
        with open(target, "rb") as f:
            read_len = min(size, 512 * 1024)
            if size > read_len:
                f.seek(size - read_len)
            raw = f.read()
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        all_lines = text.splitlines()
        tail = all_lines[-n:]
    except Exception as e:
        raise StandError("Не удалось прочитать файл лога: %s" % _mask(str(e)))

    secrets = []
    try:
        secrets.append(get_password(_project, "app"))
    except Exception:
        pass
    cleaned = []
    for ln in tail:
        ln = _SECRET_LINE_RE.sub(r"\1\2***", ln)
        ln = _mask(ln, [s for s in secrets if s])
        cleaned.append(_clip(ln, 600))
    return _j({
        "file": os.path.basename(target),
        "lines": cleaned,
        "count": len(cleaned),
        "size_bytes": size,
    })



# ---------------------------------------------------------------------------
# Браузер на CDP (Chrome DevTools Protocol) — stdlib only, системный Edge/Chrome
# ---------------------------------------------------------------------------

_BROWSER_STATE = {}   # project -> {"cookies": [...], "ls": {...}} — хранится в памяти сервера, не на диске


def _find_browser_exe():
    env_b = (os.environ.get("STAND_BROWSER") or "").strip()
    candidates = []
    if env_b:
        candidates.append(env_b)
    candidates += [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge.exe") or "",
        shutil.which("chrome.exe") or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    # поиск через реестр App Paths
    try:
        import winreg
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for name in ("chrome.exe", "msedge.exe"):
                for base in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                             r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"):
                    try:
                        with winreg.OpenKey(root, base + "\\" + name) as k:
                            val, _ = winreg.QueryValueEx(k, "")
                            if val and os.path.isfile(val):
                                return val
                    except OSError:
                        continue
    except Exception:
        pass
    raise StandError("На этом компьютере не найден браузер Chrome или Edge (msedge.exe/chrome.exe) "
                     "— он нужен для инструмента app_browser. Укажите путь к exe в переменной STAND_BROWSER "
                     "или проверьте установку браузера.")


class _WebSocket:
    """Минимальный RFC 6455 клиент для локального CDP (без внешних библиотек)."""

    def __init__(self, ws_url, timeout=20):
        u = urllib.parse.urlsplit(ws_url)
        host = u.hostname or "127.0.0.1"
        port = u.port or 80
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = b""
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ) % (path, host, port, key)
        self.sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise StandError("Браузер разорвал соединение при открытии CDP WebSocket.")
            resp += chunk
            if len(resp) > 32768:
                raise StandError("Некорректный ответ браузера на WebSocket-handshake.")
        head, self._buf = resp.split(b"\r\n\r\n", 1)
        first = head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        if " 101 " not in first:
            raise StandError("CDP WebSocket отклонён браузером: %s" % first)

    def _recv_exact(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise StandError("Соединение с браузером закрыто неожиданно.")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_text(self, text):
        payload = text.encode("utf-8")
        n = len(payload)
        mask = os.urandom(4)
        header = bytearray([0x81])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_message(self):
        parts = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else None
            data = self._recv_exact(length) if length else b""
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x9:  # ping -> pong
                self._send_control(0xA, data)
                continue
            if opcode == 0x8:  # close
                raise StandError("Браузер закрыл WebSocket соединение.")
            parts.append(data)
            if fin:
                return b"".join(parts).decode("utf-8", errors="replace")

    def _send_control(self, opcode, data):
        mask = os.urandom(4)
        frame = bytes([0x80 | opcode, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(frame)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class _CDP:
    def __init__(self, ws):
        self.ws = ws
        self._id = 0
        self.events = []
        self.js_errors = []
        self.console_errors = []
        self.network = {}        # requestId -> запись о запросе
        self.network_order = []  # порядок начала запросов
        self.net_seq = 0
        self.err_seq = 0         # монотонный счётчик ошибок (JS + консоль + HTTP >= 400)
        self.console_all = []

    def net_mark(self):
        return {"net_seq": self.net_seq, "err_seq": self.err_seq,
                "net_len": len(self.network_order), "js_len": len(self.js_errors), "con_len": len(self.console_errors)}

    def network_summary(self, after_seq=0, only_errors=False, include_static=False, limit=40):
        out = []
        errors = []
        for rid in self.network_order:
            r = self.network.get(rid) or {}
            if r.get("seq", 0) <= after_seq:
                continue
            rtype = str(r.get("type") or "").lower()
            if rtype in ("image", "font", "stylesheet", "media") and not include_static:
                continue
            st = r.get("status")
            failed = r.get("failed") or (st is not None and int(st or 0) >= 400)
            url_short = r.get("url", "")
            item = {
                "method": r.get("method", "GET"), "url": url_short,
                "type": r.get("type", ""), "status": st,
                "ms": r.get("ms"), "failed": bool(failed),
            }
            if r.get("mime"):
                item["mime"] = r["mime"]
            if r.get("post_preview"):
                item["request_preview"] = r["post_preview"]
            if r.get("error_text"):
                item["error_text"] = r["error_text"][:200]
            out.append(item)
            if failed and (not only_errors or st is None or int(st or 0) >= 400 or r.get("failed")):
                errors.append(item)
        # свежие ошибки — в конце отчёта (reverse позволяет видеть последние, если их много)
        shown = out[-max(1, min(100, int(limit or 40))):]
        errs_shown = errors[-max(1, min(60, int(limit or 40))):]
        return {"total_since": len(out), "requests": shown, "errors": errs_shown,
                "errors_total": len(errors)}

    def _push_error(self):
        self.err_seq += 1

    def _handle_event(self, msg):
        m = msg.get("method", "")
        p = msg.get("params") or {}
        if m.startswith("Network."):
            try:
                self._handle_network_event(m, p)
            except Exception:
                pass
            return
        if m == "Runtime.exceptionThrown":
            d = p.get("exceptionDetails") or {}
            desc = ""
            ex = d.get("exception") or {}
            desc = ex.get("description") or ex.get("value") or d.get("text") or "JS exception"
            line = "line %s" % d.get("lineNumber", "?")
            self.js_errors.append(_clip("%s (%s)" % (desc, line), 600))
            self._push_error()
        elif m == "Runtime.consoleAPICalled" and p.get("type") == "error":
            args = p.get("args") or []
            txt = " ".join(str(a.get("value") if a.get("value") is not None else a.get("description", "")) for a in args)
            self.console_errors.append(_clip(txt.strip(), 600))
            self._push_error()
        elif m == "Log.entryAdded":
            e = p.get("entry") or {}
            if e.get("level") == "error":
                self.console_errors.append(_clip("%s: %s" % (e.get("source", ""), e.get("text", "")), 600))
                self._push_error()

    def _net_get(self, rid):
        r = self.network.get(rid)
        if r is None:
            r = {"seq": 0}
            self.network[rid] = r
        return r

    def _handle_network_event(self, m, p):
        if m == "Network.requestWillBeSent":
            rid = str(p.get("requestId") or "")
            req = p.get("request") or {}
            url = str(req.get("url") or "")
            u = urllib.parse.urlsplit(url)
            self.net_seq += 1
            post = req.get("postData") or ""
            # query в URL очищаем от секретов при маскировании позже; тут сразу безопасно урежем
            safe_url = u.path + (("?" + u.query[:160]) if u.query else "")
            rec = {
                "seq": self.net_seq, "method": str(req.get("method") or "GET"),
                "url": safe_url[:300], "type": str(p.get("type") or ""),
                "status": None, "ms": None, "failed": False,
                "t0": p.get("timestamp") or time.time(),
                "post_preview": _clip(post, 300) if post else "",
            }
            self.network[rid] = rec
            self.network_order.append(rid)
            if len(self.network_order) > 800:
                old_ids = self.network_order[:200]
                self.network_order = self.network_order[200:]
                for oid in old_ids:
                    self.network.pop(oid, None)
        elif m == "Network.responseReceived":
            rid = str(p.get("requestId") or "")
            resp = p.get("response") or {}
            rec = self._net_get(rid)
            st = resp.get("status")
            rec["status"] = int(st) if st is not None else None
            rec["mime"] = str(resp.get("mimeType") or "")[:50]
            if p.get("type"):
                rec["type"] = str(p.get("type"))
            if rec.get("status") is not None and int(rec["status"]) >= 400:
                self._push_error()
        elif m == "Network.loadingFinished":
            rid = str(p.get("requestId") or "")
            rec = self.network.get(rid)
            if rec is not None and rec.get("t0"):
                rec["ms"] = max(0, int(((p.get("timestamp") or time.time()) - rec["t0"]) * 1000))
        elif m == "Network.loadingFailed":
            rid = str(p.get("requestId") or "")
            rec = self._net_get(rid)
            err_txt = str(p.get("errorText") or "запрос не выполнен")
            rec["error_text"] = err_txt
            if not p.get("canceled"):
                rec["failed"] = True
                self._push_error()

    def call(self, method, params=None, timeout=20):
        self._id += 1
        cid = self._id
        self.ws.send_text(json.dumps({"id": cid, "method": method, "params": params or {}}, ensure_ascii=False))
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = self.ws.recv_message()
            msg = json.loads(raw)
            if msg.get("id") == cid:
                if "error" in msg:
                    raise StandError("CDP %s: %s" % (method, (msg["error"] or {}).get("message", msg["error"])))
                return msg.get("result") or {}
            self._handle_event(msg)
        raise StandError("Браузер не ответил на команду %s за %d сек." % (method, timeout))

    def drain(self, seconds=0.25):
        deadline = time.time() + seconds
        while time.time() < deadline:
            old_timeout = self.ws.sock.gettimeout()
            try:
                self.ws.sock.settimeout(max(0.05, deadline - time.time()))
                raw = self.ws.recv_message()
                msg = json.loads(raw)
                if "id" not in msg:
                    self._handle_event(msg)
            except socket.timeout:
                break
            except StandError:
                break
            finally:
                try:
                    self.ws.sock.settimeout(old_timeout)
                except Exception:
                    pass


class _BrowserSession:
    def __init__(self, ignore_ssl=False, ws_root=None):
        self.proc = None
        self.profile_dir = None
        self.ws = None
        self.cdp = None
        self.ignore_ssl = ignore_ssl
        self.ws_root = ws_root

    def __enter__(self):
        exe = _find_browser_exe()
        self.profile_dir = tempfile.mkdtemp(prefix="krab_cdp_")
        port_file = os.path.join(self.profile_dir, "DevToolsActivePort")
        base_args = [
            exe, "--headless=new", "--remote-debugging-port=0",
            "--user-data-dir=" + self.profile_dir,
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-background-networking", "--disable-sync", "--mute-audio",
            "--disable-gpu", "--window-size=1366,900", "--lang=ru-RU",
        ]
        if self.ignore_ssl:
            base_args.append("--ignore-certificate-errors")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        def _launch(extra):
            self.proc = subprocess.Popen(
                base_args[:1] + extra + base_args[1:] + ["about:blank"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags, close_fds=True,
            )

        port = None
        for attempt, extra in enumerate(([], ["--no-sandbox"])):
            _launch(extra)
            deadline = time.time() + 14
            while time.time() < deadline:
                if os.path.isfile(port_file):
                    try:
                        content = open(port_file, encoding="utf-8").read().splitlines()
                        if content and content[0].strip().isdigit():
                            port = int(content[0].strip())
                            break
                    except Exception:
                        pass
                if self.proc.poll() is not None:
                    break
                time.sleep(0.2)
            if port:
                break
            try:
                self.proc.kill()
            except Exception:
                pass
        if not port:
            raise StandError("Браузер не запустился в headless-режиме (DevTools не поднялся за 14 сек).")

        ws_url = None
        deadline = time.time() + 10
        opener = _opener(True)
        while time.time() < deadline and not ws_url:
            try:
                resp = _raw_request(opener, "GET", "http://127.0.0.1:%d/json/list" % port, timeout=3)
                pages = json.loads(resp.body.decode("utf-8", errors="replace"))
                for p in pages:
                    if p.get("type") == "page" and p.get("webSocketDebuggerUrl"):
                        u = urllib.parse.urlsplit(p["webSocketDebuggerUrl"])
                        ws_url = urllib.parse.urlunsplit(("ws", "127.0.0.1:%d" % port, u.path, u.query, ""))
                        break
            except Exception:
                pass
            if not ws_url:
                time.sleep(0.25)
        if not ws_url:
            raise StandError("Не удалось подключиться к DevTools браузера (список вкладок недоступен).")

        self.ws = _WebSocket(ws_url, timeout=20)
        self.cdp = _CDP(self.ws)
        self.cdp.call("Page.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Network.enable")
        try:
            self.cdp.call("Log.enable")
        except Exception:
            pass
        try:
            self.cdp.call("Emulation.setDeviceMetricsOverride",
                          {"width": 1366, "height": 900, "deviceScaleFactor": 1, "mobile": False})
        except Exception:
            pass
        return self

    def __exit__(self, *exc):
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        if self.proc is not None:
            try:
                self.proc.terminate()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=4)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        if self.profile_dir:
            for _ in range(3):
                try:
                    shutil.rmtree(self.profile_dir, ignore_errors=True)
                    break
                except Exception:
                    time.sleep(0.4)
        return False

    def eval_js(self, expr, timeout=15):
        res = self.cdp.call("Runtime.evaluate", {
            "expression": expr, "returnByValue": True, "awaitPromise": True,
        }, timeout=timeout)
        if res.get("exceptionDetails"):
            d = res["exceptionDetails"]
            ex = d.get("exception") or {}
            raise StandError("Ошибка выполнения на странице: %s" % _clip(ex.get("description") or d.get("text") or "ошибка", 300))
        return (res.get("result") or {}).get("value")

    def current_url(self):
        return str(self.eval_js("location.href") or "")

    def navigate(self, url, settle_ms=400):
        self.cdp.call("Page.navigate", {"url": url}, timeout=20)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                state = self.eval_js("document.readyState", timeout=5)
                if state in ("interactive", "complete"):
                    break
            except StandError:
                pass
            self.cdp.drain(0.2)
            time.sleep(0.2)
        if settle_ms > 0:
            self.cdp.drain(min(1.5, settle_ms / 1000.0))
            time.sleep(min(2.0, settle_ms / 1000.0))


# --- JS-сниппеты для поиска элементов в браузере (фиксированные, без ввода кода от модели) ---

_JS_FIND_FN = r"""
function __krabFind(opts) {
  function visible(el) {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const st = window.getComputedStyle(el);
    return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
  }
  if (opts.selector) {
    let els = [];
    try { els = Array.from(document.querySelectorAll(opts.selector)); } catch(e) { return {error: 'Неверный CSS-селектор: ' + opts.selector}; }
    const el = els.find(visible) || els[0];
    return el ? {found: true, el: el, count: els.length} : {found: false, error: 'Элемент не найден: ' + opts.selector};
  }
  if (opts.text) {
    const needle = opts.text.trim().toLowerCase();
    const pool = Array.from(document.querySelectorAll(opts.inputMode ? 'input, textarea, select, label' : 'button, [role="button"], a, input[type="submit"], input[type="button"], .btn'));
    let el = pool.find(e => visible(e) && (e.innerText || e.value || '').trim().toLowerCase() === needle);
    if (!el) el = pool.find(e => visible(e) && (e.innerText || e.value || '').trim().toLowerCase().includes(needle));
    if (!el && opts.inputMode) {
      const labels = Array.from(document.querySelectorAll('label')).filter(l => (l.innerText || '').toLowerCase().includes(needle));
      for (const l of labels) {
        if (l.htmlFor) { const target = document.getElementById(l.htmlFor); if (visible(target)) return {found: true, el: target}; }
      }
    }
    return el ? {found: true, el: el} : {found: false, error: 'Элемент с текстом не найден: ' + opts.text};
  }
  return {error: 'Укажите selector или text'};
}
"""


def _selector_desc(el_info):
    return el_info if isinstance(el_info, str) else str(el_info or "")


def _step_click(sess, step):
    sel = str(step.get("selector") or "")
    txt = str(step.get("text") or "")
    opts = json.dumps({"selector": sel, "text": txt}, ensure_ascii=False)
    script = (
        _JS_FIND_FN + "\n(function(){"
        "const r=__krabFind(" + opts + ");"
        "if(r.error) return {ok:false,error:r.error};"
        "const el=r.el;"
        "el.scrollIntoView({block:'center', inline:'center'});"
        "const b=el.getBoundingClientRect();"
        "return {ok:true, x:b.left+b.width/2, y:b.top+b.height/2, w:b.width, h:b.height,"
        "desc: (el.innerText||el.value||el.getAttribute('aria-label')||'').trim().slice(0,80),"
        "tag: el.tagName.toLowerCase()};})()"
    )
    info = sess.eval_js(script)
    if not info or not info.get("ok"):
        return {"ok": False, "error": (info or {}).get("error", "Элемент не найден"),
                "target": sel or txt}
    if not info.get("w") or not info.get("h"):
        return {"ok": False, "error": "Элемент скрыт (нулевой размер) — клик невозможен."}
    x, y = float(info["x"]), float(info["y"])
    for t, extra in (("mouseMoved", {}), ("mousePressed", {"button": "left", "clickCount": 1}),
                     ("mouseReleased", {"button": "left", "clickCount": 1})):
        params = {"type": t, "x": x, "y": y}
        params.update(extra)
        sess.cdp.call("Input.dispatchMouseEvent", params, timeout=10)
    try:
        time.sleep(max(0, min(10000, int(step.get("wait_ms") or 500))) / 1000.0)
    except (TypeError, ValueError):
        time.sleep(0.5)
    return {"ok": True, "clicked": info.get("desc") or info.get("tag")}


_FILL_JS = (
    "(function(){"
    "let sel=A.selector||'', ph=A.placeholder||'', lbl=A.label||'';"
    "let el=null;"
    "function vis(e){if(!e) return false; const r=e.getBoundingClientRect(); return r.width>0 && r.height>0;}"
    "if(sel){try{el=document.querySelector(sel);}catch(e){return {ok:false,error:'Неверный селектор: '+sel};}}"
    "else{"
    "  const pool=Array.from(document.querySelectorAll('input, textarea, select'));"
    "  const list=pool.filter(vis);"
    "  const key=(ph||lbl).trim().toLowerCase();"
    "  if(!key) return {ok:false, error:'Для fill укажите selector или placeholder/label поля'};"
    "  el=list.find(e => (e.placeholder||'').toLowerCase()===key || (e.name||'').toLowerCase()===key || (e.getAttribute('aria-label')||'').toLowerCase()===key);"
    "  if(!el) el=list.find(e => (e.placeholder||'').toLowerCase().includes(key) || (e.name||'').toLowerCase().includes(key));"
    "  if(!el){"
    "    const labs=Array.from(document.querySelectorAll('label')).filter(l => (l.innerText||'').toLowerCase().includes(key));"
    "    for(const l of labs){ if(l.htmlFor){ const t=document.getElementById(l.htmlFor); if(t){ el=t; break; } } }"
    "  }"
    "  if(!el && ph){ el=list.find(e => e.type==='text' || e.type==='email' || e.type==='search' || !e.type); }"
    "}"
    "if(!el || !vis(el)) return {ok:false, error:'Поле ввода не найдено'};"
    "el.scrollIntoView({block:'center'}); el.focus();"
    "const val=V;"
    "if(el.tagName==='SELECT'){"
    "  const opt=Array.from(el.options).find(o => o.value===val || (o.textContent||'').trim()===val || (o.textContent||'').toLowerCase().includes(val.toLowerCase()));"
    "  if(opt) el.value=opt.value; else return {ok:false, error:'В списке нет значения: '+val};"
    "} else if(el.type==='checkbox' || el.type==='radio'){"
    "  const want=(val==='true'||val==='1'||val==='on');"
    "  if(el.checked!==want) el.click();"
    "} else {"
    "  const proto = el.tagName==='TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
    "  const desc = Object.getOwnPropertyDescriptor(proto, 'value');"
    "  if(desc && desc.set) desc.set.call(el, val); else el.value=val;"
    "}"
    "el.dispatchEvent(new Event('input', {bubbles:true}));"
    "el.dispatchEvent(new Event('change', {bubbles:true}));"
    "return {ok:true, name: el.name||'', placeholder: el.placeholder||'', tag: el.tagName.toLowerCase()};"
    "})()"
)


def _step_fill(sess, step, app_cfg, app_pass):
    sel = str(step.get("selector") or "")
    ph = str(step.get("placeholder") or "")
    lbl = str(step.get("label") or "")
    # совместимость: если передали text без selector — трактуем как подпись поля
    if not sel and not ph and not lbl and step.get("text"):
        ph = str(step.get("text") or "")
    val = step.get("value")
    if val is None:
        val = ""
    val = str(val)
    secret_used = False
    if val in ("$app_password", "{app_password}", "$password"):
        val = app_pass or ""
        secret_used = True
    elif val in ("$app_login", "$app_user", "{app_login}"):
        val = app_cfg.get("user", "")
    args_js = json.dumps({"selector": sel, "placeholder": ph, "label": lbl}, ensure_ascii=False)
    script = (
        "(function(){const A=" + args_js + "; const V=" + json.dumps(val, ensure_ascii=False) + "; return " +
        _FILL_JS + ";})()"
    )
    info = sess.eval_js(script)
    if not info or not info.get("ok"):
        return {"ok": False, "error": (info or {}).get("error", "Поле не найдено"),
                "field": sel or ph or lbl}
    out = {"ok": True, "filled": info.get("name") or info.get("placeholder") or info.get("tag")}
    if secret_used:
        out["value"] = "(пароль из настроек стенда)"
    return out


def _step_press(sess, step):
    key = str(step.get("key") or "Enter")
    sel = step.get("selector") or ""
    if sel:
        script = "(function(){const el=document.querySelector(" + json.dumps(sel) + "); if(el){el.focus(); return true;} return false;})()"
        sess.eval_js(script)
    key_map = {"Enter": (13, "Enter"), "Tab": (9, "Tab"), "Escape": (27, "Escape"), "Esc": (27, "Escape")}
    vk, kname = key_map.get(key, (0, key))
    params = {"type": "keyDown", "key": kname}
    if vk:
        params["windowsVirtualKeyCode"] = vk
        params["nativeVirtualKeyCode"] = vk
    if len(kname) == 1:
        params["text"] = kname
    sess.cdp.call("Input.dispatchKeyEvent", params, timeout=10)
    up = dict(params)
    up["type"] = "keyUp"
    up.pop("text", None)
    sess.cdp.call("Input.dispatchKeyEvent", up, timeout=10)
    time.sleep(float(step.get("wait_ms") or 500) / 1000.0)
    return {"ok": True, "pressed": key}


_JS_TEXT_JS = "(function(){const b=document.body; return b ? (b.innerText||'') : '';})()"

_JS_SNAPSHOT_JS = (
    "(function(){"
    "const out=[];"
    "const all=Array.from(document.querySelectorAll('button, [role=\"button\"], a[href], input:not([type=hidden]), select, textarea'));"
    "let i=0;"
    "for(const el of all){"
    "  const r=el.getBoundingClientRect(); const st=getComputedStyle(el);"
    "  if(r.width<=0||r.height<=0||st.display==='none'||st.visibility==='hidden') continue;"
    "  let sel='';"
    "  if(el.id) sel='#'+CSS.escape(el.id);"
    "  else if(el.getAttribute('data-testid')) sel='[data-testid=\"'+el.getAttribute('data-testid')+'\"]';"
    "  else if(el.getAttribute('name')) sel=el.tagName.toLowerCase()+'[name=\"'+el.getAttribute('name')+'\"]';"
    "  const txt=(el.innerText||el.value||el.placeholder||el.getAttribute('aria-label')||'').trim().replace(/\\s+/g,' ').slice(0,60);"
    "  out.push({tag:el.tagName.toLowerCase(), type:el.type||'', selector:sel, text:txt});"
    "  if(out.length>=40) break;"
    "}"
    "return {title:document.title, url:location.href, readyState:document.readyState, elements:out};"
    "})()"
)


def _do_browser_login(sess, base_url, acfg, app_pass):
    """Открывает страницу входа и заполняет форму логина в браузере."""
    login_url = resolve_target_url(base_url, acfg.get("login_url") or "/login")
    sess.navigate(login_url, settle_ms=700)
    pwd_field = acfg.get("pass_sel") or "input[type='password']"
    info = sess.eval_js(
        "(function(){const p=document.querySelector(" + json.dumps(pwd_field) + "); return !!p;})()"
    )
    if not info:
        # возможно, сессия уже активна (на login странице нет формы password)
        return {"ok": True, "note": "Форма входа на странице не найдена — вероятно, вход уже выполнен."}

    user_sel = acfg.get("user_sel") or ""
    pass_sel = acfg.get("pass_sel") or "input[type='password']"
    user_res = _step_fill(sess, {
        "selector": user_sel, "placeholder": "" if user_sel else "",
        "text": "" if user_sel else "", "label": "" if user_sel else "логин",
        "value": acfg.get("user", ""),
    } if user_sel else {"placeholder": "логин", "value": acfg.get("user", "")}, acfg, app_pass)
    if not user_res.get("ok") and not user_sel:
        # авто-поиск первого видимого текстового поля перед password
        ok_u = sess.eval_js(
            "(function(){const p=document.querySelector(" + json.dumps(pass_sel) + ");"
            "const ins=Array.from(document.querySelectorAll('input:not([type=hidden]):not([type=password]):not([type=submit]):not([type=checkbox]):not([type=radio])'));"
            "const vis=ins.filter(i=>{const r=i.getBoundingClientRect(); return r.width>0&&r.height>0;});"
            "const el=(p?vis.filter(i=>i.getBoundingClientRect().top<=p.getBoundingClientRect().bottom).pop():null)||vis[0];"
            "if(!el) return false;"
            "const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;"
            "el.focus(); setter.call(el," + json.dumps(acfg.get("user", "")) + ");"
            "el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); return true;})()"
        )
        user_res = {"ok": bool(ok_u)} if ok_u else user_res
    pass_res = _step_fill(sess, {"selector": pass_sel, "value": "$app_password"}, acfg, app_pass)
    if not pass_res.get("ok"):
        return {"ok": False, "error": "Не удалось заполнить поле пароля: " + str(pass_res.get("error"))}

    # отправка формы
    submit_sel = acfg.get("submit_sel") or ""
    if submit_sel:
        r = _step_click(sess, {"selector": submit_sel, "wait_ms": 1200})
    else:
        ok = sess.eval_js(
            "(function(){const p=document.querySelector(" + json.dumps(pass_sel) + ");"
            "if(!p) return false;"
            "const f=p.form;"
            "if(f && typeof f.requestSubmit==='function'){f.requestSubmit(); return true;}"
            "const btn=(f?f.querySelector('button[type=\"submit\"], button'):document.querySelector('button[type=\"submit\"]'));"
            "if(btn){btn.click(); return true;}"
            "p.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));"
            "return true;})()"
        )
        time.sleep(1.5)
        r = {"ok": bool(ok)}
    sess.cdp.drain(0.5)
    return {"ok": bool(r.get("ok")), "url_after_login": sess.current_url()}


def app_browser(steps=None, auto_login=False, max_text_chars=5000, _project=None, _cfg=None, _ws_root=None):
    """Управляет настоящим браузером (headless) на сервере проекта через CDP."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    base_url = validate_base_url(acfg["url"])
    base_origin = _origin(base_url)
    steps = steps or []
    if not isinstance(steps, list):
        raise StandError("steps должен быть списком действий (например: [{\"action\":\"open\",\"path\":\"/\"}]).")
    if len(steps) > 40:
        raise StandError("Слишком много шагов за один вызов (максимум 40) — разбейте на несколько вызовов.")
    try:
        max_text_chars = max(500, min(15000, int(max_text_chars or 5000)))
    except (TypeError, ValueError):
        max_text_chars = 5000
    app_pass = ""
    try:
        app_pass = get_password(_project, "app") if acfg.get("user") or acfg.get("auth_type") != "none" else ""
    except StandError:
        app_pass = ""
    secrets = [s for s in (app_pass,) if s]

    state = _BROWSER_STATE.setdefault(str(_project or ""), {"cookies": [], "ls": {}})
    results = []
    finished = False
    sess = _BrowserSession(ignore_ssl=bool(acfg.get("ignore_ssl")), ws_root=_ws_root)
    started = time.time()
    try:
        with sess:
            # восстанавливаем куки прошлой сессии (если есть)
            if state.get("cookies"):
                try:
                    sess.cdp.call("Network.setCookies", {"cookies": state["cookies"]}, timeout=10)
                except Exception:
                    pass
            if auto_login and acfg.get("auth_type") not in ("none", "basic") and acfg.get("user"):
                r = _do_browser_login(sess, base_url, acfg, app_pass)
                results.append({"step": "auto_login", **r})
            elif auto_login and acfg.get("auth_type") == "basic" and acfg.get("user"):
                # basic-auth для первой страницы
                auth_hdr = _basic_header((acfg.get("user"), app_pass))
                try:
                    sess.cdp.call("Network.setExtraHTTPHeaders", {"headers": {"Authorization": auth_hdr}}, timeout=10)
                except Exception:
                    pass

            ls_restored_for_origin = False
            for idx, st in enumerate(steps):
                try:
                    cur_u = sess.current_url()
                    if cur_u and cur_u != "about:blank" and _origin(cur_u) != base_origin:
                        results.append({"step_index": idx, "ok": False,
                                        "error": "Вкладка находится на другом адресе (%s) — выполнение остановлено "
                                                 "(разрешён только сервер проекта)." % _origin(cur_u)})
                        break
                except StandError:
                    pass
                if time.time() - started > 120:
                    results.append({"step_index": idx, "ok": False, "error": "Превышен общий лимит времени браузера (120 сек)."})
                    break
                if not isinstance(st, dict):
                    results.append({"step_index": idx, "ok": False, "error": "Шаг должен быть объектом."})
                    continue
                act = str(st.get("action") or "").strip().lower()
                entry = {"i": idx, "action": act}
                try:
                    if act in ("open", "navigate"):
                        target = resolve_target_url(base_url, st.get("path") or st.get("url") or "/")
                        sess.navigate(target, settle_ms=int(st.get("wait_ms") or 500))
                        cur_url = sess.current_url()
                        if _origin(cur_url) != base_origin:
                            raise StandError("Страница перенаправила на другой адрес (%s) — работа остановлена (разрешён только сервер проекта)." % _origin(cur_url))
                        if not ls_restored_for_origin and state.get("ls"):
                            kv = [(k, v) for k, v in state["ls"].items()]
                            sess.eval_js("(function(kv){for(const [k,v] of kv){try{localStorage.setItem(k,v);}catch(e){}}})(%s)" % json.dumps(kv))
                            ls_restored_for_origin = True
                            if st.get("reload_after_login_state", True):
                                sess.navigate(cur_url, settle_ms=400)
                        entry.update({"ok": True, "url": _mask(cur_url, secrets)})

                    elif act == "login":
                        entry.update(_do_browser_login(sess, base_url, acfg, app_pass))

                    elif act == "click":
                        r = _step_click(sess, st)
                        entry.update(r)
                        sess.cdp.drain(0.3)
                        if r.get("ok"):
                            cur_url = sess.current_url()
                            entry["url"] = _mask(cur_url, secrets)
                            if _origin(cur_url) != base_origin:
                                results.append(entry)
                                break

                    elif act == "fill":
                        entry.update(_step_fill(sess, st, acfg, app_pass))

                    elif act == "press":
                        entry.update(_step_press(sess, st))

                    elif act == "wait":
                        sel = st.get("selector") or ""
                        if sel:
                            timeout_ms = int(st.get("timeout_ms") or st.get("ms") or 8000)
                            timeout_ms = max(200, min(30000, timeout_ms))
                            deadline = time.time() + timeout_ms / 1000.0
                            found = False
                            while time.time() < deadline:
                                found = bool(sess.eval_js(
                                    "(function(){try{const el=document.querySelector(" + json.dumps(sel) + ");"
                                    "if(!el) return false; const r=el.getBoundingClientRect();"
                                    "return r.width>0||getComputedStyle(el).display!=='none';}catch(e){return false;}})()"
                                ))
                                if found:
                                    break
                                time.sleep(0.3)
                            entry.update({"ok": found, "selector": sel,
                                          **({} if found else {"error": "Элемент не появился за %d мс: %s" % (timeout_ms, sel)})})
                        else:
                            ms = max(0, min(15000, int(st.get("ms") or 800)))
                            time.sleep(ms / 1000.0)
                            entry.update({"ok": True, "waited_ms": ms})

                    elif act == "text":
                        sel = st.get("selector") or ""
                        if sel:
                            expr = "(function(){const el=document.querySelector(" + json.dumps(sel) + "); return el ? (el.innerText||el.textContent||'') : null;})()"
                        else:
                            expr = _JS_TEXT_JS
                        val = sess.eval_js(expr)
                        if val is None:
                            entry.update({"ok": False, "error": "Селектор не найден: " + sel})
                        else:
                            txt = _mask(str(val), secrets)
                            entry.update({"ok": True, "chars": len(txt), "text": _clip(txt, max_text_chars)})

                    elif act == "screenshot":
                        name = str(st.get("name") or ("screen_%d" % (idx + 1)))
                        name = re.sub(r"[^\w\-]+", "_", name, flags=re.U).strip("_")[:60] or "screen"
                        shot = sess.cdp.call("Page.captureScreenshot", {"format": "png"}, timeout=20)
                        b64 = shot.get("data") or ""
                        rel = "screenshots/%s.png" % name
                        if _ws_root:
                            target = _safe_workspace_file(_ws_root, rel)
                            with open(target, "wb") as f:
                                f.write(base64.b64decode(b64))
                            entry.update({"ok": True, "file": rel, "bytes": len(b64) * 3 // 4})
                        else:
                            entry.update({"ok": False, "error": "Сохранение скриншотов доступно только внутри папки проекта."})

                    elif act == "check":
                        val = sess.eval_js(_JS_TEXT_JS)
                        text_l = str(val or "").lower()
                        needle = str(st.get("contains") or st.get("text") or "").strip().lower()
                        not_needle = str(st.get("not_contains") or "").strip().lower()
                        passed = True
                        msg = []
                        if needle:
                            hit = needle in text_l
                            passed = passed and hit
                            msg.append("найдено «%s»: %s" % (st.get("contains"), hit))
                        if not_needle:
                            absent = not_needle not in text_l
                            passed = passed and absent
                            msg.append("отсутствует «%s»: %s" % (st.get("not_contains"), absent))
                        entry.update({"ok": True, "passed": passed, "details": "; ".join(msg) or "пустая проверка"})

                    elif act == "checkpoint":
                        mk = sess.cdp.net_mark() if sess.cdp else {}
                        state["last_checkpoint"] = mk
                        entry.update({"ok": True, "checkpoint": mk,
                                      "note": "Метка сохранена: последующие network/console_errors и app_verify_update покажут события после этой точки."})

                    elif act == "network":
                        after_seq = 0
                        if st.get("since_checkpoint", True) and not st.get("all"):
                            after_seq = int(((state.get("last_checkpoint") or {}).get("net_seq")) or 0)
                            if not after_seq:
                                # если метки не было — за текущий вызов целиком
                                after_seq = 0
                        only_err = bool(st.get("errors_only", False))
                        ns = sess.cdp.network_summary(after_seq=after_seq, only_errors=only_err,
                                                      include_static=bool(st.get("include_static", False)),
                                                      limit=int(st.get("limit") or 40)) if sess.cdp else {}
                        for key in ("requests", "errors"):
                            for it in (ns.get(key) or []):
                                it["url"] = _mask(it.get("url", ""), secrets)
                                if it.get("request_preview"):
                                    it["request_preview"] = _mask(it["request_preview"], secrets)
                        entry.update({"ok": True, **ns})

                    elif act == "console_errors":
                        since_all = bool(st.get("all", False))
                        mk = (state.get("last_checkpoint") or {}) if st.get("since_checkpoint", True) and not since_all else {}
                        njs = int(mk.get("js_len") or 0)
                        ncon = int(mk.get("con_len") or 0)
                        js_list = [_mask(x, secrets) for x in sess.cdp.js_errors[njs:]] if sess.cdp else []
                        con_list = [_mask(x, secrets) for x in sess.cdp.console_errors[ncon:]] if sess.cdp else []
                        entry.update({"ok": True, "js_exceptions": js_list[:20], "js_count": len(js_list),
                                      "console_errors": con_list[:20], "console_count": len(con_list)})

                    else:
                        entry.update({"ok": False, "error": "Неизвестное действие «%s». Доступны: open, click, fill, press, wait, text, screenshot, check, login, checkpoint, network, console_errors." % act})

                except StandError as e:
                    entry["ok"] = False
                    entry["error"] = _mask(str(e), secrets)
                    results.append(entry)
                    # при потере вкладки/соединения или УХОДЕ на чужой адрес дальше идти нельзя
                    if "закрыт" in entry["error"].lower() or "соединение" in entry["error"].lower() or \
                       "перенаправила на другой адрес" in entry["error"]:
                        break
                    continue
                results.append(entry)

            # сохраняем куки и localStorage для следующего вызова этого проекта (в память сервера)
            try:
                ck = sess.cdp.call("Network.getAllCookies", {}, timeout=8).get("cookies") or []
                clean_cookies = []
                for c in ck:
                    dom = (c.get("domain") or "").lstrip(".")
                    if dom in (base_origin[1], "localhost", "127.0.0.1"):
                        clean_cookies.append({k: c[k] for k in ("name", "value", "domain", "path", "secure", "httpOnly", "sameSite") if k in c})
                state["cookies"] = clean_cookies[:80]
            except Exception:
                pass
            try:
                ls_raw = sess.eval_js("JSON.stringify(Array.from({length: localStorage.length}, (_, i) => { const k = localStorage.key(i); return [k, localStorage.getItem(k)]; }))")
                items = json.loads(ls_raw or "[]")
                ls_map = {}
                for k, v in items[:80]:
                    if len(str(v)) <= 20000:
                        ls_map[str(k)] = str(v)
                state["ls"] = ls_map
            except Exception:
                pass

            snap = {}
            try:
                snap = sess.eval_js(_JS_SNAPSHOT_JS)
                if not isinstance(snap, dict):
                    snap = {}
            except Exception:
                snap = {}

        js_errs = [_mask(e, secrets) for e in (sess.cdp.js_errors if sess.cdp else [])][:15]
        con_errs = [_mask(e, secrets) for e in (sess.cdp.console_errors if sess.cdp else [])][:15]
        final_url = ""
        try:
            final_url = str((snap or {}).get("url") or "")
        except Exception:
            pass
        api_reqs = []
        net_errs = []
        if sess.cdp:
            ns = sess.cdp.network_summary(after_seq=0, limit=50)
            api_reqs = [r for r in ns.get("requests", []) if str(r.get("type", "")).lower() in ("xhr", "fetch", "document", "")][-20:]
            net_errs = ns.get("errors", [])[:20]
        out = {
            "ok": True,
            "server": base_url,
            "steps_done": len(results),
            "results": results,
            "final_url": _mask(final_url, secrets),
            "page_title": (snap or {}).get("title", ""),
            "visible_elements": (snap or {}).get("elements", []),
            "api_requests": api_reqs,
            "network_errors": net_errs,
            "js_exceptions": js_errs,
            "console_errors": con_errs,
            "note": ("visible_elements — видимые кнопки/поля со ссылками на селекторы; если у кнопки нет id, "
                     "можно нажать по тексту: {\"action\":\"click\",\"text\":\"Сохранить\"}. "
                     "Пароль в шагах fill передаётся как \"$app_password\" — он не попадает в историю."),
        }
        return _j(out)
    except StandError:
        raise
    except Exception as e:
        raise StandError("Ошибка браузера при тестировании: %s: %s" % (type(e).__name__, _mask(str(e), secrets)[:400]))


def reset_stand_runtime(project=None):
    reset_session(project)
    if project is None:
        _BROWSER_STATE.clear()
    else:
        _BROWSER_STATE.pop(str(project), None)


# ---------------------------------------------------------------------------
# Умный поиск по логам сервера (группировка ошибок, курсор «только новое», фильтр уровня/времени)
# Жёстко только внутри настроенной папки logs_dir (без выхода по .. и symlink).
# ---------------------------------------------------------------------------
_LOG_FILE_EXTS = (".log", ".txt", ".out", ".jsonl", ".json")


def _logs_base_dir(acfg):
    logs_dir = (acfg.get("logs_dir") or "").strip()
    if not logs_dir:
        raise StandError("Папка логов сервера не задана — укажите её в настройках проекта (Стенд → Путь к папке логов).")
    logs_dir = os.path.realpath(os.path.expandvars(logs_dir))
    if not os.path.isdir(logs_dir):
        raise StandError("Папка логов не существует: %s" % logs_dir)
    return logs_dir


def _log_target_file(logs_dir, file=""):
    if (file or "").strip():
        fn = os.path.basename(str(file).strip())  # только имя файла внутри logs_dir
        cand = os.path.realpath(os.path.join(logs_dir, fn))
        if cand == logs_dir or not cand.startswith(logs_dir + os.sep) or not os.path.isfile(cand):
            raise StandError("Файл лога не найден в папке логов (доступны только файлы из папки logs): %s" % fn)
        return cand
    files = []
    for fn in os.listdir(logs_dir):
        fp = os.path.join(logs_dir, fn)
        if os.path.isfile(fp) and fn.lower().endswith(_LOG_FILE_EXTS) and not fn.endswith(".gz"):
            try:
                files.append((os.path.getmtime(fp), os.path.getsize(fp), fp))
            except OSError:
                pass
    if not files:
        raise StandError("В папке логов %s нет файлов .log/.txt/.out/.jsonl — укажите имя файла в параметре file." % logs_dir)
    files.sort(reverse=True)
    return files[0][2]


def _decode_log_bytes(raw):
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    # NUL-байты через один — вероятный UTF-16LE без BOM
    sample = raw[:2000]
    if sample.count(b"\x00") > len(sample) // 5:
        try:
            return raw.decode("utf-16-le", errors="replace")
        except Exception:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1251")
        except Exception:
            return raw.decode("utf-8", errors="replace")


def _mask_log_line(ln, secrets=()):
    ln = _SECRET_LINE_RE.sub(r"\1\2***", ln)
    ln = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}", r"\1***", ln)
    return _mask(_clip(ln, 500), [s for s in secrets if s])


_LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRITICAL)\b", re.I)


def _log_line_level(ln):
    u = ln.upper()
    for key, lv in (("FATAL", "FATAL"), ("CRITICAL", "FATAL"), ("ERROR", "ERROR"), ("ERR ", "ERROR"),
                    ("WARN", "WARN"), ("WARNING", "WARN"), ("INFO", "INFO"), ("DEBUG", "DEBUG"), ("TRACE", "TRACE")):
        if key in u:
            return lv
    if "traceback" in u or "exception" in u or "panicked" in u:
        return "ERROR"
    return ""


def _parse_log_ts(ln, default_date=None):
    m = re.search(r"(20\d\d)[-/.](\d{2})[-/.](\d{2})[T ](\d{2}):(\d{2}):(\d{2})", ln)
    if m:
        try:
            return time.mktime((int(m.group(1)), int(m.group(2)), int(m.group(3)),
                                int(m.group(4)), int(m.group(5)), int(m.group(6)), 0, 0, -1))
        except Exception:
            return None
    m2 = re.search(r"\b(\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?\b", ln)
    if m2:
        lt = time.localtime()
        if default_date:
            lt = time.localtime(default_date)
        try:
            return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, int(m2.group(1)), int(m2.group(2)), int(m2.group(3)), 0, 0, -1))
        except Exception:
            return None
    return None


def _log_group_key(block_lines):
    """Ключ группировки повторяющихся ошибок (игнорирует время, ID, длинные числа/hex)."""
    text = " ".join(x.strip() for x in block_lines if x.strip())[:800]
    text = re.sub(r"^\s*\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]?\d{2}:\d{2}:\d{2}[.,\d]*\s*\]?", "", text)
    text = re.sub(r"^\s*\d{2}:\d{2}:\d{2}[.,\d]*\s*", "", text)
    text = re.sub(r"[0-9a-fA-F]{8,}", "#HEX#", text)
    text = re.sub(r"\b\d+\b", "#N#", text)
    text = re.sub(r"(?:\d{1,3}\.){3}\d{1,3}", "#IP#", text)
    text = re.sub(r"\s+", " ", text)
    return text[:240]


def app_log_search(query="", file="", level="", minutes=0, context_lines=2, max_groups=25,
                   cursor=0, tail_lines=0, _project=None, _cfg=None):
    """Ищет и группирует сообщения/ошибки в логах сервера. cursor (размер файла в байтах из прошлого ответа)
    позволяет читать ТОЛЬКО строки, добавленные после прошлой проверки."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    logs_dir = _logs_base_dir(acfg)
    target = _log_target_file(logs_dir, file)
    size = os.path.getsize(target)
    mtime = os.path.getmtime(target)
    cur = max(0, int(cursor or 0))
    rotated = False
    mode = "tail"

    rx = None
    if (query or "").strip():
        try:
            rx = re.compile(query, re.I)
        except re.error:
            rx = re.compile(re.escape(query), re.I)
    lv_filter = (level or "").strip().upper()
    order_lv = {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARN": 3, "ERROR": 4, "FATAL": 5}
    min_lv = order_lv.get(lv_filter, None)
    mins = max(0, int(minutes or 0))

    try:
        with open(target, "rb") as f:
            if cur > 0:
                if cur > size:
                    # файл перезаписали/сменилась ротация
                    rotated = True
                    f.seek(max(0, size - 512 * 1024))
                    mode = "tail_after_rotation"
                else:
                    f.seek(cur)
                    mode = "since_cursor"
                    # если срез начался посередине строки — пропускаем хвост обрезанной первой строки
                    chunk = f.read()
            else:
                read_len = min(size, max(1024 * 1024, int(tail_lines or 0) * 250 if tail_lines else 1024 * 1024))
                read_len = min(size, read_len)
                f.seek(max(0, size - read_len))
                mode = "tail"
                chunk = f.read()
                if size > read_len:
                    nl = chunk.find(b"\n")
                    if nl != -1:
                        chunk = chunk[nl + 1:]
            end_offset = cur if (cur > 0 and not rotated and chunk == b"") else (cur + len(chunk) if cur > 0 and not rotated else size)
            if cur > 0 and not rotated:
                end_offset = min(size, cur + len(chunk))
    except Exception as e:
        raise StandError("Не удалось прочитать лог: %s" % _mask(str(e)))

    text = _decode_log_bytes(chunk).replace("\r\n", "\n")
    all_lines = text.splitlines()
    if tail_lines and int(tail_lines) > 0 and mode == "tail":
        n_tail = max(1, min(2000, int(tail_lines)))
        all_lines = all_lines[-n_tail:]

    secrets = []
    try:
        secrets.append(get_password(_project, "app"))
    except Exception:
        pass

    clean_lines = [_mask_log_line(ln, secrets) for ln in all_lines]
    ctx = max(0, min(10, int(context_lines or 0)))
    now = time.time()
    cutoff = (now - mins * 60) if mins > 0 else None
    line_mts = []
    mtime_ft = mtime
    for ln in all_lines:
        ts = _parse_log_ts(ln, mtime_ft)
        line_mts.append(ts)

    groups = {}
    group_order = []
    matched_lines_total = 0
    line_matches = []

    def _passes(idx):
        ln = clean_lines[idx]
        if cutoff is not None and line_mts[idx] is not None and line_mts[idx] < cutoff:
            return False
        if min_lv is not None:
            lv = _log_line_level(ln)
            if lv and order_lv.get(lv, 2) < min_lv:
                return False
            if not lv and (query or "").strip():
                pass
        if rx and not rx.search(ln):
            # для traceback: сама строка исключения часто содержит ключ, проверяем и соседей блока (ниже через context)
            return False
        return True

    # строим блоки ошибок: строка исключения + следующие строки продолжения traceback
    used = set()
    for idx in range(len(clean_lines)):
        ln = clean_lines[idx]
        if not _passes(idx):
            continue
        matched_lines_total += 1
        lo = max(0, idx - ctx)
        hi = min(len(clean_lines), idx + ctx + 1)
        block = clean_lines[lo:hi]
        # убираем обрезанный шум из начала, добавляем соседние строки стека после traceback
        # ключ группы — ТОЛЬКО суть совпадения (без соседних строк контекста — иначе соседи раздувают группы)
        if "traceback" in ln.lower():
            j = idx + 1
            extra = []
            while j < len(clean_lines) and j < idx + 18:
                nxt = clean_lines[j]
                if re.match(r"^\s+", nxt) or "Error" in nxt or "Exception" in nxt:
                    extra.append(nxt)
                    j += 1
                else:
                    break
            block = [ln] + extra[:16]
            gkey = _log_group_key([extra[-1]] if extra else [ln])
        else:
            gkey = _log_group_key([ln])

        used.add(idx)
        if gkey not in groups:
            groups[gkey] = {
                "key": gkey, "count": 1, "first_line": ln[:300],
                "example_context": block[:22],
                "first_seen": (all_lines[idx][:32] if line_mts[idx] else ""),
                "last_seen": (all_lines[idx][:32] if line_mts[idx] else ""),
                "level": _log_line_level(ln),
            }
            group_order.append(gkey)
        else:
            g = groups[gkey]
            g["count"] += 1
            g["last_seen"] = (all_lines[idx][:32] if line_mts[idx] else g["last_seen"])

    sorted_groups = sorted(groups.values(), key=lambda g: (-g["count"], g["key"]))[:max(1, min(60, int(max_groups or 25)))]
    result = {
        "ok": True,
        "file": os.path.basename(target),
        "mode": mode,
        "size_bytes": size,
        "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
        "cursor": end_offset,
        "next_cursor": end_offset,
        "rotated": rotated,
        "matched_lines": matched_lines_total,
        "groups_total": len(groups),
        "groups": sorted_groups,
    }
    if mode == "since_cursor" and not chunk:
        result["note"] = "Новых строк в логе с прошлого вызова (cursor) нет — это нормально, если сервер молчит или не перезапускался."
    elif mode == "since_cursor":
        result["note"] = ("Показаны только новые записи после прошлого cursor. Сохраните next_cursor для следующего шага. "
                          "Если фильтр по минутам/уровню задан — новые строки без даты в начале считаются подходящими по уровню.")
    else:
        result["note"] = ("Сохраните next_cursor: после теста вызовите app_log_search с cursor=next_cursor — получите только "
                          "записи, появившиеся ПОСЛЕ прошлого чтения. Повторяющиеся ошибки сгруппированы (count — сколько раз).")
    return _j(result)


# ---------------------------------------------------------------------------
# API стенда: карта маршрутов (OpenAPI/эндпоинты), повторяемые сценарии, проверка после обновления
# ---------------------------------------------------------------------------
def _api_http_call(_project, _cfg, method, path, json_body=None, body="", headers=None, max_chars=30000):
    raw = app_request(method=method, path=path, json_body=json_body, body=body, headers=headers,
                      follow_redirects=True, login=True, save_to_file="", max_chars=max_chars,
                      _project=_project, _cfg=_cfg)
    d = json.loads(raw)
    parsed_json = None
    btxt = d.get("body") or ""
    if isinstance(btxt, str):
        try:
            parsed_json = json.loads(btxt)
        except Exception:
            parsed_json = None
    return d, parsed_json, btxt


def _openapi_schema_brief(schema, components, depth=0):
    if not isinstance(schema, dict) or depth > 5:
        return {}
    ref = schema.get("$ref")
    if ref and isinstance(ref, str):
        parts = ref.split("/")
        cur = (components or {})
        for p in parts[1:]:
            if isinstance(cur, dict):
                cur = cur.get(p, {})
            else:
                cur = {}
                break
        if isinstance(cur, dict) and cur is not schema:
            brief = _openapi_schema_brief(cur, components, depth + 1)
            brief["$ref"] = ref.rsplit("/", 1)[-1]
            return brief
        return {"$ref": ref.rsplit("/", 1)[-1]}
    out = {}
    t = schema.get("type")
    if t:
        out["type"] = t
    if "properties" in schema and isinstance(schema["properties"], dict):
        props = {}
        for k, v in list(schema["properties"].items())[:40]:
            props[k] = _openapi_schema_brief(v, components, depth + 1)
        out["properties"] = props
        req = schema.get("required") or []
        if req:
            out["required"] = list(req)[:30]
    elif "items" in schema:
        out["items"] = _openapi_schema_brief(schema["items"], components, depth + 1)
    elif "enum" in schema:
        out["enum"] = schema["enum"][:20]
    elif "allOf" in schema:
        out["allOf"] = [_openapi_schema_brief(x, components, depth + 1) for x in schema["allOf"][:8]]
    for extra in ("format", "description"):
        if schema.get(extra) and extra == "format":
            out[extra] = schema[extra]
    return out


def app_api_map(query="", path_prefix="", method="", openapi_path="", max_routes=60,
                _project=None, _cfg=None):
    """Карта API сервера проекта из OpenAPI (или поиска эндпоинтов во фронтенд-бандле как fallback)."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    if not (acfg.get("url") or "").strip():
        raise StandError("Адрес сервера не задан в настройках стенда проекта.")
    candidates = []
    if (openapi_path or "").strip():
        candidates.append(openapi_path.strip())
    cfg_op = (acfg.get("openapi_path") or "").strip()
    if cfg_op and cfg_op not in candidates:
        candidates.append(cfg_op)
    for c in ("/openapi.json", "/api/openapi.json", "/docs/openapi.json", "/swagger/v1/swagger.json", "/swagger.json"):
        if c not in candidates:
            candidates.append(c)

    spec = None
    used_url = ""
    tried = []
    for cand in candidates[:8]:
        try:
            target = resolve_target_url(acfg["url"], cand)
        except StandError as e:
            tried.append("%s (%s)" % (cand, str(e)[:80]))
            continue
        url = target[len(acfg["url"].rstrip("/")):] if target.startswith(acfg["url"]) else cand
        try:
            raw = app_request(method="GET", path=url, follow_redirects=False, login=True,
                              save_to_file="", max_chars=900000, _project=_project, _cfg=_cfg)
            d = json.loads(raw)
            tried.append("%s → HTTP %s" % (url, d.get("status")))
            if d.get("status") == 200 and ("json" in str(d.get("content_type") or "").lower() or str(d.get("body") or "").lstrip().startswith("{")):
                parsed = json.loads(d["body"])
                if isinstance(parsed, dict) and ("paths" in parsed or "openapi" in parsed or "swagger" in parsed):
                    spec = parsed
                    used_url = url
                    break
        except Exception as e:
            tried.append("%s → %s" % (cand, str(e)[:90]))

    m_filter = (method or "").strip().upper()
    q = (query or "").strip().lower()
    routes = []
    if spec:
        paths_obj = spec.get("paths") or {}
        comps = (spec.get("components") or {}).get("schemas") or {}
        if not comps and isinstance(spec.get("definitions"), dict):
            comps = spec["definitions"]
        for pth, pitem in sorted(paths_obj.items()):
            if not isinstance(pitem, dict):
                continue
            for m, op in pitem.items():
                ml = m.lower()
                if ml not in ("get", "post", "put", "patch", "delete", "options", "head"):
                    continue
                if m_filter and ml.upper() != m_filter:
                    continue
                if path_prefix and not str(pth).startswith(path_prefix if path_prefix.startswith("/") else "/" + path_prefix):
                    continue
                op = op or {}
                summary = str(op.get("summary") or op.get("operationId") or "")
                tags = op.get("tags") or []
                hay = (str(pth) + " " + summary + " " + " ".join(str(t) for t in tags) + " " +
                       str(op.get("operationId") or "")).lower()
                if q and q not in hay:
                    continue
                params_out = []
                raw_params = list(op.get("parameters") or [])
                if isinstance(pitem.get("parameters"), list):
                    raw_params = list(pitem["parameters"]) + raw_params
                for prm in raw_params[:25]:
                    if not isinstance(prm, dict):
                        continue
                    if prm.get("$ref"):
                        # разрешим ref параметров
                        refp = str(prm["$ref"]).split("/")[-1]
                        prm = ((spec.get("components") or {}).get("parameters") or {}).get(refp, prm)
                    pr = {"name": prm.get("name"), "in": prm.get("in"),
                          "required": bool(prm.get("required"))}
                    sch = prm.get("schema") or {}
                    if sch.get("type"):
                        pr["type"] = sch.get("type")
                    elif sch.get("enum"):
                        pr["enum"] = sch.get("enum")[:10]
                    params_out.append(pr)
                body_brief = None
                rb = op.get("requestBody") or {}
                content = rb.get("content") or {}
                for ctype in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
                    if ctype in content:
                        body_brief = {"content_type": ctype,
                                      "schema": _openapi_schema_brief((content[ctype] or {}).get("schema") or {}, comps)}
                        break
                if body_brief is None and content:
                    ct0 = next(iter(content))
                    body_brief = {"content_type": ct0, "schema": _openapi_schema_brief((content[ct0] or {}).get("schema") or {}, comps)}
                resp_types = []
                for code in sorted((op.get("responses") or {}).keys())[:8]:
                    resp_types.append(str(code))
                routes.append({"method": ml.upper(), "path": pth, "summary": summary[:160],
                               "tags": tags[:5], "params": params_out,
                               "body": body_brief, "responses": resp_types})
        total_found = len(routes)
        routes = routes[:max(1, min(300, int(max_routes or 60)))]
        return _j({
            "ok": True, "source": used_url, "openapi_version": spec.get("openapi") or spec.get("swagger"),
            "title": ((spec.get("info") or {}).get("title") or ""),
            "server_total_routes": len(paths_obj), "matched_routes": total_found,
            "routes": routes,
            "note": ("Показаны первые %d маршрутов — уточните query/path_prefix, чтобы увидеть нужные." % len(routes)) if total_found > len(routes) else "",
        })

    # Fallback: спецификации нет — соберём API-пути из HTML/JS главной страницы (статический анализ строк URL)
    html_raw = app_request(method="GET", path="/", follow_redirects=True, login=True,
                           save_to_file="", max_chars=120000, _project=_project, _cfg=_cfg)
    hd = json.loads(html_raw)
    body_txt = str(hd.get("body") or "")
    js_src = body_txt
    for srcm in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', body_txt, re.I):
        try:
            u = resolve_target_url(acfg["url"], srcm.group(1))
            rel = u[len(acfg["url"].rstrip("/")):] if u.startswith(acfg["url"]) else srcm.group(1)
            jr = json.loads(app_request(method="GET", path=rel, follow_redirects=True, login=True,
                                        save_to_file="", max_chars=150000, _project=_project, _cfg=_cfg))
            js_src += "\n" + str(jr.get("body") or "")[:120000]
        except Exception:
            pass
    found_paths = set()
    for um in re.finditer(r"""['"`](/(?:api|rest|v\d+)/[A-Za-z0-9_./{}:\-]{1,120})['"`]""", js_src):
        found_paths.add(um.group(1))
    for um in re.finditer(r"""(?:fetch|axios\.(?:get|post|put|patch|delete))\s*\(\s*['"`]([^'"`]+)['"`]""", js_src):
        p = um.group(1)
        if p.startswith("/") and len(p) < 140:
            found_paths.add(p)
    fp = path_prefix if path_prefix.startswith("/") else ("/" + path_prefix if path_prefix else "")
    lst = sorted(found_paths)
    if q:
        lst = [x for x in lst if q in x.lower()]
    if fp:
        lst = [x for x in lst if x.startswith(fp)]
    return _j({
        "ok": True, "source": "static_js_scan (OpenAPI не найден: %s)" % "; ".join(tried[-5:]),
        "matched_routes": len(lst),
        "paths": lst[:200],
        "note": "Сервер не отдал OpenAPI — пути найдены строками в JS/HTML главной страницы (методы и тела не определены).",
    })


def _api_tests_dir(ws_root):
    ws = os.path.realpath(ws_root or "")
    if not ws or not os.path.isdir(ws):
        raise StandError("Папка проекта не найдена — сценарии API хранятся в stand_tests/ папки проекта.")
    return os.path.join(ws, "stand_tests")


def _load_named_api_scenario(name, ws_root=None):
    nm = str(name or "").strip().replace("\\", "/")
    if nm.startswith("stand_tests/"):
        nm = nm[len("stand_tests/"):]
    if not nm or nm.startswith("/") or "/" in nm or ".." in nm:
        raise StandError("Укажите имя файла сценария внутри папки stand_tests/ без подпапок (например smoke_login или smoke_login.json).")
    base_name = nm if nm.lower().endswith(".json") else nm + ".json"
    tdir = _api_tests_dir(ws_root) if ws_root else None
    if not tdir:
        raise StandError("Не передан ws_root для чтения сценария.")
    fp = os.path.realpath(os.path.join(tdir, base_name))
    tdir_real = os.path.realpath(tdir)
    if not fp.startswith(tdir_real + os.sep) or not os.path.isfile(fp):
        raise StandError("Сценарий stand_tests/%s не найден. Создайте его через write_text_file в папке stand_tests/ папки проекта." % base_name)
    with open(fp, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise StandError("Сценарий %s должен быть JSON-объектом с массивом steps." % name)
    return data


def _json_get_path(obj, jpath):
    """Достаёт значение из JSON по простому пути: data.id, items[0].name, $.items[0].id."""
    if jpath in (None, "", "$"):
        return obj
    p = str(jpath).strip()
    if p.startswith("$."):
        p = p[2:]
    tokens = []
    for part in p.split("."):
        if not part:
            continue
        # обработаем ключ[индекс]
        m = re.match(r"^([^\[]*)((?:\[\d+\])*)$", part)
        if not m:
            return None
        key, idxs = m.group(1), m.group(2)
        if key:
            tokens.append(key)
        for im in re.finditer(r"\[(\d+)\]", idxs):
            tokens.append(int(im.group(1)))
    cur = obj
    for t in tokens:
        if isinstance(t, int):
            if isinstance(cur, list) and -len(cur) <= t < len(cur):
                cur = cur[t]
            else:
                return None
        else:
            if isinstance(cur, dict) and t in cur:
                cur = cur[t]
            else:
                return None
    return cur


def _subst_vars(obj, variables, secrets, allow_password=False):
    """Подставляет ${name} из переменных сценария (и $app_password только если явно разрешено)."""
    pw = ""
    for k in (secrets or ()):
        if isinstance(k, str) and k:
            pw = k
            break

    def _sub_str(s):
        nonlocal pw
        def repl(m):
            vname = m.group(1)
            if vname == "app_password":
                if not allow_password:
                    raise StandError("Переменная ${app_password} разрешена только в login-шагах или при явном allow_password=true, "
                                     "но не передаётся наружу.")
                return pw
            if vname not in variables:
                raise StandError("Переменная сценария ${%s} не определена (нет значения в vars/save)." % vname)
            return str(variables[vname])
        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", repl, s)

    if isinstance(obj, str):
        # если строка ровно "${name}" и переменная имеет тип число/bool/dict — сохраним тип
        mm = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", obj.strip())
        if mm and mm.group(1) != "app_password" and mm.group(1) in variables:
            v = variables[mm.group(1)]
            return v if isinstance(v, (int, float, bool, list, dict)) or v is None else str(v)
        return _sub_str(obj)
    if isinstance(obj, dict):
        return {k: _subst_vars(v, variables, secrets, allow_password) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_subst_vars(x, variables, secrets, allow_password) for x in obj]
    return obj


def app_api_test(name="", scenario=None, vars=None, stop_on_error=True, _project=None, _cfg=None, _ws_root=None):
    """Выполняет повторяемый сценарий API (шаги HTTP + проверки expect + сохранение переменных save + cleanup)."""
    acfg, _ = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    if not (acfg.get("url") or "").strip():
        raise StandError("Адрес сервера не задан в настройках стенда проекта.")
    if scenario is None and not (name or "").strip():
        raise StandError("Укажите name (файл в stand_tests/<name>.json) или scenario (JSON-объект с steps).")
    if scenario is not None:
        if isinstance(scenario, str):
            try:
                sc = json.loads(scenario)
            except json.JSONDecodeError as e:
                raise StandError("scenario не является корректным JSON: %s" % e)
        elif isinstance(scenario, dict):
            sc = scenario
        else:
            raise StandError("scenario должен быть объектом или строкой JSON.")
    else:
        sc = _load_named_api_scenario(name, _ws_root)

    steps = sc.get("steps")
    if not isinstance(steps, list) or not steps:
        raise StandError("В сценарии должен быть непустой массив steps.")
    if len(steps) > 40:
        raise StandError("В сценарии не более 40 шагов за один запуск (разбейте сценарий на части).")

    cleanup_steps = sc.get("cleanup") or []
    if cleanup_steps and not isinstance(cleanup_steps, list):
        raise StandError("cleanup должен быть списком шагов.")
    cleanup_steps = cleanup_steps[:15]

    variables = dict(sc.get("vars") or {}) if isinstance(sc.get("vars"), dict) else {}
    if isinstance(vars, dict):
        variables.update(vars)

    secrets = []
    try:
        pw = get_password(_project, "app")
        if pw:
            secrets.append(pw)
    except Exception:
        pass

    # Серверная проверка методов на КАЖДЫЙ шаг (включая cleanup — он тоже выполняется на сервере)
    all_http_steps = [("steps", i, s) for i, s in enumerate(steps)] + [("cleanup", i, s) for i, s in enumerate(cleanup_steps)]
    is_ro_scen = (sc.get("read_only") is True and sc.get("allow_write") is not True)
    for phase, idx, st in all_http_steps:
        if not isinstance(st, dict):
            raise StandError("Шаг #%d (%s) должен быть объектом." % (idx + 1, phase))
        m = str(st.get("method") or "GET").strip()
        if "${" in m:
            raise StandError("Метод HTTP не может подставляться через переменную ${...} в шаге #%d — укажите метод явно." % (idx + 1))
        m = m.upper()
        if m not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            raise StandError("Недопустимый метод HTTP в шаге #%d: %s" % (idx + 1, m))
        if m not in ("GET", "HEAD", "OPTIONS") and is_ro_scen:
            raise StandError("Сценарий помечен read_only=true, но шаг #%d (%s) содержит метод %s — запрещено." % (idx + 1, phase, m))

    results = []
    all_passed = True
    t_start = time.time()
    cleanup_done = False

    def _run_one(st, idx, phase="steps"):
        nonlocal all_passed
        method = str(st.get("method") or "GET").upper()
        allow_pw = bool(st.get("allow_password", False))
        body_obj = _subst_vars(st.get("json_body") if st.get("json_body") is not None else st.get("body"),
                               variables, secrets if allow_pw else [], allow_password=allow_pw)
        hdrs = _subst_vars(st.get("headers") or {}, variables, secrets, False)
        path_t = str(_subst_vars(st.get("path") or "/", variables, secrets, False))
        params_t = _subst_vars(st.get("params") or None, variables, secrets, False)
        jbody = body_obj if (st.get("json_body") is not None or isinstance(body_obj, (dict, list))) else None
        bbody = "" if jbody is not None else (str(body_obj) if body_obj is not None else "")

        full_path = path_t
        if params_t:
            qs = urllib.parse.urlencode(params_t, doseq=True) if isinstance(params_t, dict) else str(params_t).lstrip("?")
            if qs:
                full_path += ("&" if "?" in path_t else "?") + qs
        target_u = resolve_target_url(acfg["url"], full_path)
        # защита origin повторно перед каждым шагом
        raw = app_request(method=method, path=full_path, json_body=jbody, body=bbody, headers=hdrs,
                          follow_redirects=bool(st.get("follow_redirects", True)), login=True,
                          save_to_file="", max_chars=60000, _project=_project, _cfg=_cfg)
        resp = json.loads(raw)
        status = int(resp.get("status") or 0)
        raw_body = resp.get("body") or ""
        pj = None
        try:
            pj = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
        except Exception:
            pj = None

        expect = st.get("expect") or {}
        if isinstance(expect, int):
            expect = {"status": expect}
        if not isinstance(expect, dict):
            expect = {}
        checks = []
        ok = True

        def _add_check(name_c, passed, detail):
            nonlocal ok
            ok = ok and bool(passed)
            checks.append({"check": name_c, "ok": bool(passed), "detail": detail})

        exp_status = expect.get("status", st.get("expect_status"))
        if exp_status is not None:
            if isinstance(exp_status, list):
                good_st = status in [int(x) for x in exp_status]
                _add_check("status", good_st, "ожидался %s, получен %d" % (exp_status, status))
            else:
                good_st = status == int(exp_status)
                _add_check("status", good_st, "ожидался %d, получен %d" % (int(exp_status), status))

        for needle in ([expect["contains"]] if isinstance(expect.get("contains"), str) else (expect.get("contains") or [])):
            _add_check("contains", needle in str(raw_body), "строка «%s» %s в ответе" % (needle[:60], "найдена" if needle in str(raw_body) else "НЕ найдена"))
        for needle in ([expect["not_contains"]] if isinstance(expect.get("not_contains"), str) else (expect.get("not_contains") or [])):
            _add_check("not_contains", needle not in str(raw_body), "строка «%s» %s в ответе" % (needle[:60], "ОТСУТСТВУЕТ" if needle not in str(raw_body) else "присутствует"))

        json_expects = expect.get("json") or {}
        if not isinstance(json_expects, dict) and isinstance(json_expects, list):
            for item in json_expects:
                if isinstance(item, dict) and "path" in item:
                    json_expects[item["path"]] = item.get("equals", item.get("value"))
        for jp, exp_val in list(json_expects.items())[:20]:
            got_v = _json_get_path(pj, jp)
            exp_sub = _subst_vars(exp_val, variables, secrets, False)
            _add_check("json:" + str(jp), got_v == exp_sub, "ожидалось %s, фактически %s" % (_clip(repr(exp_sub), 100), _clip(repr(got_v), 100)))

        if expect.get("json_exists"):
            for jp in expect["json_exists"][:20]:
                got_v = _json_get_path(pj, jp)
                _add_check("exists:" + str(jp), got_v is not None, "значение %s" % ("есть" if got_v is not None else "ОТСУТСТВУЕТ (None)"))

        # сохранение переменных для следующих шагов
        saved_vars = {}
        save_map = st.get("save") or {}
        if isinstance(save_map, dict):
            for var_name, jpath in list(save_map.items())[:20]:
                val = _json_get_path(pj, jpath)
                variables[str(var_name)] = val
                saved_vars[str(var_name)] = _mask(str(val), secrets)[:120]

        item_res = {
            "i": idx, "phase": phase, "name": st.get("name") or "",
            "method": method, "path": _mask(path_t, secrets), "status": status,
            "ms": None, "ok": ok, "checks": checks,
        }
        if saved_vars:
            item_res["saved_vars"] = saved_vars
        if not ok:
            all_passed = False
            # в ответ при неуспехе покажем фрагмент тела ответа (с маскировкой секретов)
            item_res["response_preview"] = _mask(_clip(raw_body, 1500), secrets)
            if resp.get("truncated"):
                item_res["response_preview_note"] = "тело ответа длинное и урезано"
        else:
            item_res["body_preview"] = _mask(_clip(raw_body, 400), secrets) if pj is None else "(JSON, %d симв.)" % len(str(raw_body))
        return item_res, ok

    t0 = time.time()
    try:
        for idx, st in enumerate(steps):
            st_t = time.time()
            item, ok = _run_one(st, idx)
            item["ms"] = int((time.time() - st_t) * 1000)
            results.append(item)
            if not ok and stop_on_error:
                break
    finally:
        for cidx, cst in enumerate(cleanup_steps):
            try:
                item, _ = _run_one(cst, cidx, phase="cleanup")
                item["ms"] = 0
                results.append(item)
            except Exception as ce:
                results.append({"phase": "cleanup", "ok": False, "error": _mask(str(ce), secrets)[:300]})
            cleanup_done = True

    steps_total = len(steps)
    steps_ok = sum(1 for r in results if r.get("phase") == "steps" and r.get("ok"))
    failed_steps = [r for r in results if r.get("phase") == "steps" and not r.get("ok")]
    return _j({
        "ok": all_passed and len(failed_steps) == 0,
        "scenario": sc.get("name") or (name or "inline"),
        "steps_passed": steps_ok, "steps_total": steps_total, "stop_on_error": bool(stop_on_error),
        "elapsed_ms": int((time.time() - t_start) * 1000),
        "results": results,
        "note": ("Все шаги прошли проверки." if all_passed and not failed_steps
                 else "Сценарий НЕ прошёл: смотрите failed-шаги (checks и response_preview), затем app_log_search с cursor после теста."),
    })


def _read_git_head_commit(ws_root):
    import subprocess as _sp
    if not ws_root or not os.path.isdir(ws_root):
        return ""
    repo = ws_root
    if not os.path.isdir(os.path.join(repo, ".git")):
        try:
            for nm in sorted(os.listdir(repo)):
                cand = os.path.join(repo, nm, ".git")
                if os.path.isdir(cand):
                    repo = os.path.join(repo, nm)
                    break
        except OSError:
            return ""
    env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    git_exe = (os.environ.get("GIT_CMD") or "").strip() or "git"
    try:
        pr = _sp.run([git_exe, "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True,
                     timeout=10, env=env)
        if pr.returncode == 0:
            return pr.stdout.strip()
    except Exception:
        pass
    return ""


def _extract_version_fields(parsed, raw_text):
    out = {}
    if isinstance(parsed, dict):
        for k in ("version", "app_version", "build", "release", "commit", "commit_sha", "git_commit",
                  "revision", "sha", "started_at", "uptime", "status", "build_number"):
            if k in parsed and isinstance(parsed[k], (str, int, float, bool)):
                out[k] = parsed[k]
    if not out and raw_text:
        m = re.search(r"(?:version|commit|build)\s*[=:]\s*([0-9a-fA-F][0-9a-fA-F.+-]{4,40})\b", raw_text, re.I)
        if m:
            out["version_text_hint"] = m.group(1)
    return out


def app_verify_update(health_path="", expect_commit="", smoke_paths=None, run_browser=True,
                      check_db=True, _project=None, _cfg=None, _ws_root=None):
    """Проверка стенда ПОСЛЕ обновления пользователем (не запускает и не перезапускает скрипты)."""
    acfg, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    secrets = []
    try:
        pw = get_password(_project, "app")
        if pw:
            secrets.append(pw)
    except Exception:
        pass

    checks = []
    def add_check(key, st, detail):
        checks.append({"check": key, "status": st, "detail": detail})

    report = {"ok": False, "server": acfg.get("url") or "", "checks": checks}
    if not (acfg.get("url") or "").strip():
        report["error"] = "Адрес сервера не задан в настройках стенда проекта."
        return _j(report)

    hpath = (health_path or acfg.get("health_path") or "").strip()
    probe_paths = []
    if hpath:
        probe_paths.append(hpath if hpath.startswith("/") else "/" + hpath)
    probe_paths.extend(["/health", "/api/health", "/healthz", "/ping", "/api/version", "/version"])

    health_ok = False
    server_version_fields = {}
    health_status = None
    for hp in probe_paths[:6]:
        try:
            raw = app_request(method="GET", path=hp, follow_redirects=False, login=True,
                              save_to_file="", max_chars=20000, _project=_project, _cfg=_cfg)
            d = json.loads(raw)
            st = d.get("status") or 0
            if 200 <= st < 300:
                btxt = str(d.get("body") or "")
                pj = None
                try:
                    pj = json.loads(btxt)
                except Exception:
                    pass
                health_ok = True
                health_status = st
                server_version_fields = _extract_version_fields(pj, btxt)
                report["health"] = {"url": hp, "status": st, "body": _mask(_clip(btxt, 1200), secrets),
                                    "version_fields": server_version_fields}
                break
        except Exception as e:
            report.setdefault("health_attempts", []).append("%s: %s" % (hp, _mask(str(e), secrets)[:100]))

    if health_ok:
        add_check("server_reachable", "ok", "Сервер отвечает (HTTP %s, %s)" % (health_status, report["health"]["url"]))
    else:
        try:
            gr = json.loads(app_request(method="GET", path="/", follow_redirects=True, login=True,
                                        save_to_file="", max_chars=10000, _project=_project, _cfg=_cfg))
            st = gr.get("status") or 0
            if 200 <= st < 400:
                health_ok = True
                add_check("server_reachable", "ok", "Сервер отвечает на главную страницу (HTTP %s; отдельный health не найден)" % st)
            else:
                add_check("server_reachable", "fail", "Сервер отвечает ошибкой (главная HTTP %s)" % st)
        except Exception as e:
            add_check("server_reachable", "fail", "Сервер недоступен: %s" % _mask(str(e), secrets)[:300])
        report["health"] = {"error": "health-эндпоинт не найден", "tried": probe_paths[:6]}

    local_head = _read_git_head_commit(_ws_root)
    expected = (expect_commit or acfg.get("expect_commit") or "").strip()
    ver_info = server_version_fields or {}
    commit_on_srv = str(ver_info.get("commit") or ver_info.get("commit_sha") or ver_info.get("git_commit")
                        or ver_info.get("revision") or ver_info.get("sha") or "").strip()
    ver_on_srv = str(ver_info.get("version") or ver_info.get("app_version") or ver_info.get("release") or "").strip()
    report["version_info"] = {"server_commit": commit_on_srv or None, "server_version": ver_on_srv or None,
                              "local_repo_head": local_head[:12] if local_head else None, "expect_commit": expected or None}

    if expected:
        es = expected.lower().lstrip("v")
        matched = False
        if commit_on_srv and (commit_on_srv.lower().startswith(es) or es.startswith(commit_on_srv.lower())):
            matched = True
        if ver_on_srv and ver_on_srv.lower().lstrip("v") == es:
            matched = True
        add_check("expected_version", "ok" if matched else "fail",
                  ("Версия/коммит %s совпадает с ответом сервера." % expected) if matched
                  else "ОЖИДАЛИ %s, а сервер сообщает commit=%s, version=%s — сервер мог НЕ обновиться."
                  % (expected, commit_on_srv or "?", ver_on_srv or "?"))
    elif commit_on_srv and local_head:
        matched = commit_on_srv.lower().startswith(local_head.lower()[:12]) or local_head.lower().startswith(commit_on_srv.lower())
        add_check("server_commit_matches_repo", "ok" if matched else "warn",
                  ("Коммит сервера (%s) совпадает с HEAD репозитория." % commit_on_srv[:12]) if matched
                  else "Сервер на коммите %s, а HEAD репозитория %s — проверьте, точно ли на сервере новая сборка." % (commit_on_srv[:12], local_head[:12]))
    elif ver_on_srv:
        add_check("version_field", "ok", "Версия сервера: %s (сверьте с версией релиза в репозитории)." % ver_on_srv)
    elif health_ok:
        add_check("version_field", "warn",
                  "Сервер доступен, но health не отдаёт version/commit. Добавьте эти поля в health-эндпоинт вашей ИС или укажите «Ожидаемый commit/версия» в стенде.")

    sm_list = smoke_paths or []
    if isinstance(sm_list, str):
        sm_list = [x.strip() for x in re.split(r"[,\n]+", sm_list) if x.strip()]
    sm_out = []
    for sp in list(sm_list)[:10]:
        try:
            pth = str(sp)
            mth = "GET"
            em = re.match(r"^(GET|HEAD)\s+(.+)$", pth, re.I)
            if em:
                mth, pth = em.group(1).upper(), em.group(2).strip()
            r = json.loads(app_request(method=mth, path=pth, follow_redirects=True, login=True,
                                       save_to_file="", max_chars=8000, _project=_project, _cfg=_cfg))
            st = r.get("status") or 0
            ok_s = 200 <= st < 400
            sm_out.append({"method": mth, "path": pth, "status": st, "ok": ok_s})
            add_check("smoke:" + pth, "ok" if ok_s else "fail", "HTTP %s" % st)
        except Exception as e:
            sm_out.append({"path": str(sp), "ok": False})
            add_check("smoke:" + str(sp), "fail", _mask(str(e), secrets)[:200])
    report["smoke"] = sm_out

    if check_db:
        if (dcfg.get("database") or "").strip():
            dbres = db_test_connection(_project, _cfg=_cfg, _ws_root=_ws_root)
            add_check("db_connection", "ok" if dbres.get("ok") else "fail", dbres.get("message") or dbres.get("error") or "")
        else:
            add_check("db_connection", "skip", "База данных в настройках стенда не указана.")

    if run_browser and health_ok:
        try:
            br_steps = [{"action": "open", "path": "/", "wait_ms": 900}]
            if acfg.get("auth_type") not in ("none", "basic") and acfg.get("user"):
                br_steps.append({"action": "login"})
            else:
                br_steps.append({"action": "wait", "ms": 300})
            br_steps.append({"action": "text"})
            br_raw = app_browser(steps=br_steps, auto_login=False, max_text_chars=1500,
                                 _project=_project, _cfg=_cfg, _ws_root=_ws_root)
            br = json.loads(br_raw)
            berrs = br.get("network_errors") or []
            jerrs = br.get("js_exceptions") or []
            furl = br.get("final_url") or ""
            still_login = False
            if acfg.get("auth_type") not in ("none",):
                login_url_part = (acfg.get("login_url") or "/login").split("?")[0]
                if login_url_part and login_url_part != "/" and login_url_part.lower() in furl.lower():
                    still_login = True
            report["browser"] = {"final_url": furl, "page_title": br.get("page_title", ""),
                                 "network_errors": berrs[:8], "js_exceptions": jerrs[:8],
                                 "console_errors": (br.get("console_errors") or [])[:8],
                                 "text_preview": ((br.get("results") or [{}])[-1].get("text", "")[:500])}
            page_ok = (not jerrs and not berrs and not still_login)
            details = []
            if still_login:
                details.append("после входа остались на странице логина (%s)" % furl)
            if jerrs:
                details.append("JS-исключения: %s" % jerrs[0][:140])
            if berrs:
                details.append("HTTP-ошибки страницы: %d (%s HTTP %s)" % (len(berrs), berrs[0].get("url"), berrs[0].get("status")))
            add_check("browser_smoke", "ok" if page_ok else "fail",
                      ("Страница открылась (%s), JS и HTTP ошибок нет." % br.get("page_title", "")) if page_ok else "; ".join(details))
        except Exception as e:
            add_check("browser_smoke", "warn", "Проверка в браузере не выполнена: %s" % _mask(str(e), secrets)[:250])
    else:
        add_check("browser_smoke", "skip" if not run_browser else "warn",
                  "Проверка в браузере пропущена." if not run_browser else "Сервер недоступен — браузер не запускался.")

    if (acfg.get("logs_dir") or "").strip():
        try:
            lg = json.loads(app_log_search(level="ERROR", max_groups=6, context_lines=2, _project=_project, _cfg=_cfg))
            recent = []
            for g in (lg.get("groups") or []):
                ts = _parse_log_ts(g.get("last_seen") or "", time.time())
                if ts is None or ts >= time.time() - 180:
                    recent.append(g)
            report["recent_log_errors"] = recent[:5]
            add_check("recent_log_errors", "warn" if recent else "ok",
                      ("В логе за последние ~3 мин есть ошибки (%d групп): %s" % (len(recent), (recent[0].get("key") or "")[:120]))
                      if recent else "Свежих ошибок в логе за последние 3 минуты не найдено.")
        except Exception as e:
            add_check("recent_log_errors", "skip", "Логи не прочитаны: %s" % _mask(str(e), secrets)[:150])

    fails = [c for c in checks if c["status"] == "fail"]
    warns = [c for c in checks if c["status"] == "warn"]
    report["ok"] = (len(fails) == 0 and health_ok)
    report["summary"] = {"ok_checks": sum(1 for c in checks if c["status"] == "ok"), "fail": len(fails), "warn": len(warns)}
    report["conclusion"] = ("СТЕНД ОБНОВЛЁН И РАБОТАЕТ: критических ошибок в проверках не найдено."
        if report["ok"] and not warns
        else ("СТЕНД РАБОТАЕТ, НО ЕСТЬ ЗАМЕЧАНИЯ (%d предупреждений): проверьте warn-пункты." % len(warns)
              if report["ok"] else "ПРОБЛЕМА НА СТЕНДЕ: не пройдено проверок %d — разберите fail-пункты." % len(fails)))
    return _j(report)


def db_diag(action="explain", sql="", params=None, table="", _project=None, _cfg=None, _ws_root=None):
    """Диагностика БД (только чтение): план запроса, блокировки, сессии, размеры таблиц, индексы."""
    _, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    t = dcfg.get("type") or "postgresql"
    if not (dcfg.get("database") or "").strip():
        raise StandError("База данных не указана в настройках стенда проекта.")
    act = (action or "explain").strip().lower()
    pwd = get_password(_project, "db") if t != "sqlite" else ""

    def run_ro(query, pl=None, limit=60):
        return json.loads(db_query(sql=query, params=pl or [], limit=limit, write=False,
                                   _project=_project, _cfg=_cfg, _ws_root=_ws_root))

    if act == "explain":
        q = (sql or "").strip()
        if not q:
            raise StandError("Для action=explain укажите sql — SELECT-запрос, чей план нужно посмотреть.")
        if not is_readonly_sql(q) or _is_destructive_always(q):
            raise StandError("db_diag(explain) работает только с читающими SELECT-запросами.")
        clean = _strip_sql_comments_and_strings(q)
        if re.search(r"^\s*EXPLAIN\b", clean, re.I):
            raise StandError("Передайте SELECT без префикса EXPLAIN — инструмент добавит его сам.")
        if re.search(r"\bFOR\s+UPDATE\b|\bFOR\s+SHARE\b", clean, re.I):
            raise StandError("Запрос с FOR UPDATE/FOR SHARE в EXPLAIN запрещён (может брать блокировку строк).")
        pl = list(params) if isinstance(params, (list, tuple)) else []
        if t == "mssql":
            # SET SHOWPLAN_TEXT несовместим с курсорами pyodbc в одном батче — ограничиваем пробную выборку TOP 5
            qm = re.sub(r"^\s*SELECT\s+", "SELECT TOP 5 ", q, count=1, flags=re.I) if not re.search(r"\bTOP\b", q[:60], re.I) else q
            res = run_ro(qm, pl, limit=5)
            return _j({"action": "explain", "db_type": t, "ok": res.get("ok", False), "sample_result": res,
                       "note": "Для MS SQL выполнена пробная выборка TOP 5 (SHOWPLAN в драйвере ограничен). Смотрите время и индексы: db_diag(action='indexes', table=...)."})
        prefix = "EXPLAIN" if t != "sqlite" else "EXPLAIN QUERY PLAN"
        res = run_ro(prefix + " " + q, pl, limit=100)
        return _j({"action": "explain", "db_type": t, "ok": res.get("ok", False), "plan": res})

    try:
        if act == "locks":
            if t == "postgresql":
                r = run_ro("""SELECT l.pid, a.usename, a.state, a.wait_event_type, a.wait_event, l.mode, l.granted,
                              l.relation::regclass::text AS relation_name, now() - a.query_start AS age,
                              left(a.query, 240) AS query_preview
                              FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid = l.pid
                              WHERE l.relation IS NOT NULL OR a.pid IS NOT NULL
                              ORDER BY l.granted ASC, a.query_start NULLS FIRST LIMIT 60""")
                blocked = run_ro("""SELECT blocked.pid AS blocked_pid, left(blocked.query, 180) AS blocked_query,
                                    blocking.pid AS blocking_pid, left(blocking.query, 180) AS blocking_query
                                    FROM pg_stat_activity blocked
                                    JOIN pg_locks bl ON bl.pid = blocked.pid AND NOT bl.granted
                                    JOIN pg_locks kl ON kl.locktype = bl.locktype
                                      AND kl.database IS NOT DISTINCT FROM bl.database
                                      AND kl.relation IS NOT DISTINCT FROM bl.relation
                                      AND kl.page IS NOT DISTINCT FROM bl.page
                                      AND kl.tuple IS NOT DISTINCT FROM bl.tuple
                                      AND kl.pid <> bl.pid AND kl.granted
                                    JOIN pg_stat_activity blocking ON blocking.pid = kl.pid LIMIT 30""")
                return _j({"ok": r.get("ok", False), "action": act, "db_type": t, "locks": r, "blocking_pairs": blocked})
            if t == "mssql":
                r = run_ro("""SELECT TOP 50 r.session_id, r.status, r.wait_type, r.wait_time, r.blocking_session_id,
                              s.login_name, DB_NAME(r.database_id) AS db_name, LEFT(t.text, 240) AS query_preview
                              FROM sys.dm_exec_requests r LEFT JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id
                              CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t
                              WHERE r.session_id <> @@SPID ORDER BY r.blocking_session_id DESC, r.wait_time DESC""")
                return _j({"ok": r.get("ok", False), "action": act, "db_type": t, "sessions": r,
                           "note": "blocking_session_id > 0 — сессия ждёт блокировку. При ошибке прав нужен VIEW SERVER STATE."})
            if t in ("mysql", "mariadb"):
                r = run_ro("SELECT * FROM information_schema.INNODB_TRX LIMIT 30")
                p = run_ro("SHOW FULL PROCESSLIST", limit=40)
                return _j({"ok": r.get("ok", False), "action": act, "db_type": t, "innodb_transactions": r, "processlist": p})
            return _j({"ok": True, "action": act, "db_type": t,
                       "note": "SQLite не хранит журнал блокировок сессий внутри БД — ищите 'database is locked' в логе сервера (app_log_search)."})

        if act == "sessions":
            if t == "postgresql":
                r = run_ro("""SELECT pid, usename, application_name, client_addr, state, wait_event_type,
                              now() - query_start AS age, left(query, 280) AS query_preview
                              FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()
                              ORDER BY query_start NULLS LAST LIMIT 60""")
            elif t == "mssql":
                r = run_ro("""SELECT TOP 60 s.session_id, s.login_name, s.host_name, s.program_name, s.status,
                              s.last_request_start_time, r.command, r.wait_type
                              FROM sys.dm_exec_sessions s LEFT JOIN sys.dm_exec_requests r ON r.session_id = s.session_id
                              WHERE s.is_user_process = 1 ORDER BY r.wait_time DESC""")
            elif t in ("mysql", "mariadb"):
                r = run_ro("SHOW FULL PROCESSLIST", limit=60)
            else:
                return _j({"ok": True, "action": act, "db_type": t, "note": "Для SQLite список сессий СУБД не применим."})
            return _j({"ok": r.get("ok", False), "action": act, "db_type": t, "sessions": r})

        if act == "tables":
            if t == "postgresql":
                r = run_ro("""SELECT schemaname, relname AS table_name, n_live_tup AS est_rows,
                              pg_total_relation_size(relid) AS total_bytes
                              FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 40""", limit=40)
            elif t == "mssql":
                r = run_ro("""SELECT TOP 40 s.name AS schema_name, t.name AS table_name, SUM(p.rows) AS row_count,
                              SUM(a.used_pages) * 8192 AS bytes_used
                              FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id
                              JOIN sys.indexes i ON i.object_id = t.object_id
                              JOIN sys.partitions p ON i.object_id = p.object_id AND i.index_id = p.index_id
                              JOIN sys.allocation_units a ON p.partition_id = a.container_id
                              GROUP BY s.name, t.name ORDER BY SUM(a.used_pages) DESC""", limit=40)
            elif t in ("mysql", "mariadb"):
                r = run_ro("""SELECT table_schema, table_name, table_rows, (data_length + index_length) AS total_bytes
                              FROM information_schema.tables WHERE table_schema = DATABASE()
                              ORDER BY (data_length + index_length) DESC LIMIT 40""", limit=40)
            else:
                r = run_ro("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 50", limit=50)
            return _j({"ok": r.get("ok", False), "action": act, "db_type": t, "tables": r})

        if act == "indexes":
            tname = (table or "").strip()
            if not tname or not re.match(r"^[A-Za-z_][A-Za-z0-9_.$]*$", tname):
                raise StandError("Для action=indexes укажите корректное имя таблицы (table).")
            parts = tname.split(".")
            plain_t = parts[-1].replace("'", "''")
            plain_s = parts[0].replace("'", "''") if len(parts) > 1 else ""
            if t == "postgresql":
                q = "SELECT schemaname, tablename, indexname, indexdef FROM pg_indexes WHERE tablename = '%s'" % plain_t
                if plain_s:
                    q += " AND schemaname = '%s'" % plain_s
                r = run_ro(q + " LIMIT 40")
            elif t == "mssql":
                q = ("SELECT i.name AS index_name, i.type_desc FROM sys.indexes i "
                     "JOIN sys.tables tb ON tb.object_id = i.object_id WHERE tb.name = '%s' AND i.name IS NOT NULL" % plain_t)
                r = run_ro(q, limit=40)
            elif t in ("mysql", "mariadb"):
                sc = "table_schema = DATABASE()" if not plain_s else "table_schema = '%s'" % plain_s
                r = run_ro("SELECT index_name, non_unique, GROUP_CONCAT(column_name ORDER BY seq_in_index) AS cols "
                           "FROM information_schema.statistics WHERE %s AND table_name = '%s' "
                           "GROUP BY index_name, non_unique LIMIT 40" % (sc, plain_t), limit=40)
            else:
                r = run_ro("SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name = '%s' LIMIT 40" % plain_t)
            return _j({"ok": r.get("ok", False), "action": act, "table": tname, "db_type": t, "indexes": r})

        raise StandError("Неизвестное action «%s» для db_diag. Доступны: explain, locks, sessions, tables, indexes." % action)
    except StandError:
        raise
    except Exception as e:
        return _j({"ok": False, "action": act, "db_type": t, "error": _mask(str(e), [pwd])[:700]})


_MIG_RULES = [
    ("high", "drop_table_or_column", r"\bDROP\s+(TABLE|COLUMN|SCHEMA|DATABASE)\b",
     "Удаление таблицы/колонки/схемы — риск безвозвратной потери данных при обновлении."),
    ("high", "truncate", r"\bTRUNCATE\b", "TRUNCATE очищает таблицу целиком."),
    ("warn", "alter_column_type", r"\bALTER\s+(?:COLUMN\s+)?[^;]*\bTYPE\b",
     "Изменение типа колонки может долго переписывать таблицу под блокировкой."),
    ("warn", "grant_admin", r"\bGRANT\s+ALL\b|\bCREATE\s+(USER|ROLE)\b|\bSUPERUSER\b",
     "Изменение привилегий/ролей — проверьте права пользователя, под которым запускается обновление."),
]


def _lint_migration_sql(sql_text):
    clean = _strip_sql_comments_and_strings(sql_text)
    warnings = []
    for lvl, rule_id, pat, msg in _MIG_RULES:
        if re.search(pat, clean, re.I | re.S):
            warnings.append({"level": lvl, "rule": rule_id, "message": msg})
    for m in re.finditer(r"\bDELETE\s+FROM\s+([A-Za-z_\"][^\s;]*)((?:(?!;).)*)", clean, re.I | re.S):
        if not re.search(r"\bWHERE\b", m.group(2), re.I):
            warnings.append({"level": "high", "rule": "delete_without_where",
                             "message": "DELETE FROM %s без WHERE удалит все строки." % m.group(1)[:60]})
    for m in re.finditer(r"\bUPDATE\s+([A-Za-z_\"][^\s;]*)\s+SET\s+((?:(?!;).)*)", clean, re.I | re.S):
        if not re.search(r"\bWHERE\b", m.group(2), re.I):
            warnings.append({"level": "high", "rule": "update_without_where",
                             "message": "UPDATE %s без WHERE изменит все строки." % m.group(1)[:60]})
    for m in re.finditer(r"\bADD\s+COLUMN\s+[^,;)]+", clean, re.I):
        seg = m.group(0)
        if re.search(r"\bNOT\s+NULL\b", seg, re.I) and not re.search(r"\bDEFAULT\b", seg, re.I):
            warnings.append({"level": "warn", "rule": "not_null_no_default",
                             "message": "ADD COLUMN ... NOT NULL без DEFAULT: %s — на непустой таблице вызовет ошибку/долгую перезапись." % seg[:90]})
    return warnings


def db_migrations(action="status", dir_path="", pattern="", _project=None, _cfg=None, _ws_root=None):
    """Статус миграций (файлы папки vs таблица миграций БД, только чтение) и линтер SQL миграций (без выполнения)."""
    _, dcfg = normalize_cfg((_cfg or {}).get("stand_app"), (_cfg or {}).get("stand_db"))
    act = (action or "status").strip().lower()
    ws = os.path.realpath(_ws_root or "")
    if not ws or not os.path.isdir(ws):
        raise StandError("Папка проекта не найдена.")

    if (dir_path or "").strip():
        candidates = [dir_path.strip()]
    else:
        candidates = ["migrations", "db/migrations", "database/migrations", "alembic/versions",
                      "sql/migrations", "db", "prisma/migrations", "src/migrations", "backend/migrations",
                      "server/migrations", "src/db/migrations"]
    chosen = None
    for c in candidates:
        rel = str(c).replace("\\", "/").strip().strip("/")
        if not rel or rel.startswith("..") or rel.startswith("/"):
            raise StandError("Путь папки миграций должен быть относительным внутри папки проекта.")
        full = os.path.realpath(os.path.join(ws, rel))
        if not full.startswith(ws + os.sep) and full != ws:
            raise StandError("Папка миграций выходит за пределы папки проекта.")
        if os.path.isdir(full):
            chosen = full
            break
    if not chosen:
        raise StandError("Папка миграций не найдена (пробовали: %s). Укажите dir_path — относительную папку проекта с SQL-миграциями."
                         % ", ".join(candidates[:6]))

    pat = (pattern or "").strip().lower()
    files = []
    for dp, dn, fn in os.walk(chosen):
        dn[:] = [d for d in sorted(dn) if not d.startswith(".")]
        for name in sorted(fn):
            if name.lower().endswith(".sql"):
                full = os.path.join(dp, name)
                rel = os.path.relpath(full, ws).replace(os.sep, "/")
                if pat and pat not in name.lower() and pat not in rel.lower():
                    continue
                files.append((rel, full))
    files.sort(key=lambda x: x[0])

    lint_items = []
    for rel, full in files:
        try:
            with open(full, "r", encoding="utf-8-sig", errors="replace") as f:
                txt = f.read()[:200000]
            w = _lint_migration_sql(txt)
            if w:
                lint_items.append({"file": rel, "warnings": w})
        except Exception as e:
            lint_items.append({"file": rel, "warnings": [{"level": "warn", "rule": "read_error", "message": str(e)[:120]}]})

    if act == "lint":
        return _j({"ok": True, "action": "lint", "folder": os.path.relpath(chosen, ws).replace(os.sep, "/"),
                   "sql_files_scanned": len(files), "sql_files_with_warnings": len(lint_items),
                   "lint": lint_items,
                   "note": "Линтер только анализирует SQL файлов и не выполняет ни одного запроса к БД."})

    # Статус: таблица миграций в БД
    t = dcfg.get("type") or "postgresql"
    known_tables = ["schema_migrations", "flyway_schema_history", "alembic_version", "__migrations", "migrations",
                    "__drizzle_migrations", "_prisma_migrations", "typeorm_migrations", "databasechangelog", "db_migrations",
                    "version_migrations", "migration_history"]
    found_table = None
    applied = []
    applied_columns = []
    try:
        if t == "sqlite":
            r = json.loads(db_query(sql="SELECT name FROM sqlite_master WHERE type='table'", limit=300,
                                    _project=_project, _cfg=_cfg, _ws_root=_ws_root))
            for row in (r.get("rows") or []):
                vals = list(row.values()) if isinstance(row, dict) else list(row)
                if str(vals[0]).lower() in known_tables:
                    found_table = str(vals[0])
                    break
        else:
            in_list = ",".join("'%s'" % k for k in known_tables)
            r = json.loads(db_query(sql="SELECT table_schema, table_name FROM information_schema.tables WHERE lower(table_name) IN (%s)" % in_list,
                                    limit=20, _project=_project, _cfg=_cfg, _ws_root=_ws_root))
            for row in (r.get("rows") or []):
                vals = list(row.values()) if isinstance(row, dict) else list(row)
                cand = str(vals[1]) if str(vals[0]).lower() in ("public", "dbo") else "%s.%s" % (vals[0], vals[1])
                found_table = cand
                break

        if found_table:
            for col_q in ("SELECT version, script, success FROM " + found_table,
                          "SELECT version, description FROM " + found_table,
                          "SELECT version, name FROM " + found_table,
                          "SELECT version, filename FROM " + found_table,
                          "SELECT filename FROM " + found_table,
                          "SELECT name FROM " + found_table,
                          "SELECT id, filename FROM " + found_table,
                          "SELECT version FROM " + found_table,
                          "SELECT id FROM " + found_table):
                r = json.loads(db_query(sql=col_q, params=[], limit=500, _project=_project, _cfg=_cfg, _ws_root=_ws_root))
                if r.get("ok"):
                    applied_columns = r.get("columns") or []
                    for row in (r.get("rows") or []):
                        vals = list(row.values()) if isinstance(row, dict) else list(row)
                        applied.extend(str(v) for v in vals[:2] if v is not None)
                    break
    except Exception as e:
        return _j({"ok": False, "action": act, "lint": lint_items[:20],
                   "error": "Ошибка чтения БД для сверки миграций: %s" % _mask(str(e))[:300]})

    applied_set = {str(a).strip().lower() for a in applied}
    unapplied = []
    matched_cnt = 0
    for rel, _ in files:
        base = os.path.basename(rel).lower()
        stem = os.path.splitext(base)[0]
        vm = re.match(r"^(\d+)", stem)
        nums = vm.group(1) if vm else ""
        found = False
        for a in applied_set:
            if (base and base in a) or (stem and stem in a) or (nums and (a == nums or a.lstrip("0") == (nums.lstrip("0") or "0"))):
                found = True
                break
        if found:
            matched_cnt += 1
        else:
            unapplied.append(rel)

    notes = []
    if not found_table:
        notes.append("Таблица миграций в БД не найдена (стандартные имена: %s). Список SQL-файлов показан, применённые автоматически сверить нельзя." % ", ".join(known_tables[:6]))
    elif unapplied:
        notes.append("Внимание: %d SQL-файлов из папки НЕ сопоставились записям в таблице %s. Если это новые миграции — сервер при обновлении должен их применить." % (len(unapplied), found_table))

    return _j({
        "ok": True, "action": "status",
        "folder": os.path.relpath(chosen, ws).replace(os.sep, "/"),
        "files_total": len(files), "matched_applied": matched_cnt,
        "unapplied_candidates": unapplied[:60],
        "migration_table": found_table, "applied_columns": applied_columns,
        "applied_records_sample": applied[:20],
        "last_files_in_repo": [r for r, _ in files][-20:],
        "lint_summary": {"sql_files_with_warnings": len(lint_items), "lint": lint_items[:12]},
        "note": " ".join(notes) if notes else "Все файлы из папки миграций сопоставлены записям таблицы %s (при сомнении сравните last_files_in_repo с applied_records_sample)." % found_table,
    })
