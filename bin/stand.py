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
    for k in ("login_url", "user_field", "pass_field", "user_sel", "pass_sel", "submit_sel", "logs_dir"):
        a[k] = str(a[k] or "")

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


def tool_requires_autonomy(name, args):
    """Серверная проверка: нужен ли режим «Полная автономность» для вызова."""
    args = args if isinstance(args, dict) else {}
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
        read_actions = {"open", "navigate", "wait", "text", "screenshot", "check"}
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

    def _handle_event(self, msg):
        m = msg.get("method", "")
        p = msg.get("params") or {}
        if m == "Runtime.exceptionThrown":
            d = p.get("exceptionDetails") or {}
            desc = ""
            ex = d.get("exception") or {}
            desc = ex.get("description") or ex.get("value") or d.get("text") or "JS exception"
            line = "line %s" % d.get("lineNumber", "?")
            self.js_errors.append(_clip("%s (%s)" % (desc, line), 600))
        elif m == "Runtime.consoleAPICalled" and p.get("type") == "error":
            args = p.get("args") or []
            txt = " ".join(str(a.get("value") if a.get("value") is not None else a.get("description", "")) for a in args)
            self.console_errors.append(_clip(txt.strip(), 600))
        elif m == "Log.entryAdded":
            e = p.get("entry") or {}
            if e.get("level") == "error":
                self.console_errors.append(_clip("%s: %s" % (e.get("source", ""), e.get("text", "")), 600))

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

                    else:
                        entry.update({"ok": False, "error": "Неизвестное действие «%s». Доступны: open, click, fill, press, wait, text, screenshot, check, login." % act})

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
                snap = sess.eval_js(_JS_SNAPSHOT_JS) or {}
            except Exception:
                pass

        js_errs = [_mask(e, secrets) for e in (sess.cdp.js_errors if sess.cdp else [])][:15]
        con_errs = [_mask(e, secrets) for e in (sess.cdp.console_errors if sess.cdp else [])][:15]
        final_url = ""
        try:
            final_url = str((snap or {}).get("url") or "")
        except Exception:
            pass
        out = {
            "ok": True,
            "server": base_url,
            "steps_done": len(results),
            "results": results,
            "final_url": _mask(final_url, secrets),
            "page_title": (snap or {}).get("title", ""),
            "visible_elements": (snap or {}).get("elements", []),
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
