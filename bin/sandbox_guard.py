# -*- coding: utf-8 -*-
"""
Сторож-прелюдия песочницы КРАБа.

Подключается В ДОЧЕРНИЙ ПРОЦЕСС перед пользовательским кодом (run_python_snippet):
    python sandbox_guard.py -c "<код>"
Перехватывает опасные операции и разрешает их только внутри рабочей папки:

  * open(), io.open(), os.open()            — пути только внутри рабочей папки
  * os.rename/replace/remove/mkdir/...      — то же
  * shutil.rmtree/copy*/move                — то же
  * subprocess.*, os.system, os.popen       — запрещены полностью
  * os.startfile, os.exec*, os.spawn*        — запрещены (запуск программ)
  * socket (сеть)                           — запрещена полностью
  * ctypes/pydll                            — запрещены (обход перехватчиков)
  * winreg (реестр Windows)                 — запрещён
  * импорт модулей программы (app, tools)   — запрещён (иначе агент обошёл бы
                                              режимы прав и мог бы увидеть секреты)
  * tempfile                                — пишет только в рабочую папку
  * Сетевые библиотеки (requests, httpx, urllib, urllib3, socketserver...)
    сохраняют обычную работу, но их транспорт — socket — заблокирован сторожем.

Перехват НЕ путь к абсолютной безопасности (reflection и низкоуровневые WinAPI
частично обходимы), он закрывает случайный вред и обычные каналы.
Полная изоляция — Job Object / контейнер (см. варианты песочницы).

Рабочая папка передаётся переменной окружения KRAB_SANDBOX_DIR.
Сторож отключается переменной KRAB_SANDBOX_OFF=1 (используется в тестах).
"""
import os
import sys as _sys

if os.environ.get("KRAB_SANDBOX_OFF") == "1":
    pass  # сторож отключён — ничего не перехватываем
else:
    _ROOT = os.path.realpath(os.environ.get("KRAB_SANDBOX_DIR") or os.getcwd())

    class _SandboxViolation(PermissionError):
        """Попытка выйти за пределы рабочей папки или выполнить запрещённое действие."""

    # корень установки Python — разрешено ЧТЕНИЕ ресурсов библиотек
    # (numpy/pandas/matplotlib сами читают tzdata, шрифты и т.п. из site-packages)
    _PY_ROOT = os.path.dirname(os.path.dirname(os.__file__)).lower()

    def _in_root(path, write=False):
        """True, если path (после realpath) внутри рабочей папки (или — при чтении — внутри установки Python)."""
        try:
            rp = os.path.realpath(os.path.abspath(path))
        except Exception:
            return False
        rp = rp.lower()
        if rp == _ROOT.lower() or rp.startswith(_ROOT.lower() + os.sep):
            return True
        if not write and _PY_ROOT and (rp == _PY_ROOT or rp.startswith(_PY_ROOT + os.sep)):
            return True
        return False

    def _check(path, what):
        if path is None:
            return
        try:
            s = str(path)
        except Exception:
            return
        # UNC-пути (\\server\share) — всегда вне рабочей папки
        if s.startswith("\\\\"):
            raise _SandboxViolation(
                "Песочница КРАБа: %s запрещён — сетевой путь вне рабочей папки (%s)" % (what, s[:120]))
        _is_write = any(t in what for t in ("запись", "создание", "переимен", "перезапись", "удалени", "удаление", "обрезка", "shutil"))
        if not _in_root(s, write=_is_write):
            raise _SandboxViolation(
                "Песочница КРАБа: %s запрещён — путь вне рабочей папки (%s). "
                "Доступны только файлы внутри рабочей папки проекта." % (what, s[:120]))

    # ---------------- импорт модулей программы: запрещён ----------------
    # Иначе код агента мог бы сделать `import tools` / `import stand` и вызвать инструменты напрямую,
    # обойдя проверки прав на сервере (режим «Только чтение», «Доступ в интернет»),
    # а также увидеть модули с секретами в памяти.
    _BLOCKED_MODULES = ("app", "tools", "stand", "sandbox_guard")

    try:
        _BIN_DIR = os.path.dirname(os.path.abspath(__file__)).lower()
    except Exception:
        _BIN_DIR = ""

    def _is_program_file(origin):
        try:
            if not origin or not str(origin).lower().endswith(".py"):
                return False
            rp = os.path.realpath(str(origin)).lower()
            return bool(_BIN_DIR and (rp.startswith(_BIN_DIR + os.sep))) and \
                   os.path.basename(rp) in ("app.py", "tools.py", "stand.py", "sandbox_guard.py")
        except Exception:
            return False

    class _ProgramImportBlocker:
        """Запрещает импорт модулей самой программы (в т.ч. через spec_from_file_location)."""

        def find_spec(self, fullname, path=None, target=None):
            root = fullname.split(".")[0]
            if root in _BLOCKED_MODULES:
                raise ImportError(
                    "Песочница КРАБа: импорт модулей программы (%s) запрещён." % root)
            # обход через importlib.util.spec_from_file_location под другим именем:
            # если spec ведёт на app.py/tools.py/stand.py — отклоняем
            try:
                for finder in _sys.meta_path:
                    if finder is self or not hasattr(finder, "find_spec"):
                        continue
                    try:
                        spec = finder.find_spec(fullname, path, target)
                    except Exception:
                        spec = None
                    if spec is not None:
                        if _is_program_file(getattr(spec, "origin", None)):
                            raise ImportError(
                                "Песочница КРАБа: загрузка модуля программы (%s) под другим именем запрещена."
                                % os.path.basename(str(spec.origin)))
                        break
            except ImportError:
                raise
            except Exception:
                pass
            return None

        def find_module(self, fullname, path=None):  # старый API (на всякий случай)
            self.find_spec(fullname, path)
            return None

    _sys.meta_path.insert(0, _ProgramImportBlocker())

    # Прямая загрузка файла мимо meta_path: importlib.util.spec_from_file_location(name, path)
    # сразу создаёт SourceFileLoader и зовёт его exec_module. Перехватываем здесь по origin.
    try:
        import importlib.machinery as _machinery
        for _loader_cls in (_machinery.SourceFileLoader, _machinery.SourcelessFileLoader):
            if getattr(_loader_cls, "_krab_guarded", False):
                continue
            _orig_exec = _loader_cls.exec_module

            def _make_loader_exec(_orig_exec=_orig_exec):
                def _guarded_exec_module(self, module):
                    origin = getattr(self, "name", "")
                    try:
                        origin_path = getattr(self, "path", "") or origin
                    except Exception:
                        origin_path = origin
                    if _is_program_file(origin_path):
                        raise ImportError(
                            "Песочница КРАБа: загрузка файла модуля программы (%s) запрещена."
                            % os.path.basename(str(origin_path)))
                    return _orig_exec(self, module)
                return _guarded_exec_module

            _loader_cls.exec_module = _make_loader_exec()
            _loader_cls._krab_guarded = True
    except Exception:
        pass

    # каталог bin из sys.path убираем: там лежат app.py/tools.py программы
    try:
        _here = os.path.dirname(os.path.abspath(__file__))
        _sys.path[:] = [p for p in _sys.path if os.path.abspath(p or ".") != _here]
    except Exception:
        pass

    # ---------------- open / io.open ----------------
    import builtins as _builtins
    _orig_open = _builtins.open

    def _guarded_open(file, mode="r", *args, **kwargs):
        # режимы с "+" и "w"/"a"/"x" — запись; "r"/"rb" — чтение. Проверяем оба направления.
        _m = mode if isinstance(mode, str) else ""
        _writing = any(c in _m for c in "wax+")
        _check(file, "открытие файла (запись)" if _writing else "открытие файла")
        return _orig_open(file, mode, *args, **kwargs)

    _builtins.open = _guarded_open

    import io as _io
    if hasattr(_io, "open") and _io.open is not _guarded_open:
        _io.open = _guarded_open

    # ---------------- os: файловые операции ----------------
    import os as _osmod
    _OS_GUARDED = {
        "rename": ("переименование файла", 0, 1),
        "replace": ("перезапись файла", 0, 1),
        "remove": ("удаление файла", 0, None),
        "unlink": ("удаление файла", 0, None),
        "mkdir": ("создание папки", 0, None),
        "makedirs": ("создание папки", 0, None),
        "rmdir": ("удаление папки", 0, None),
        "removedirs": ("удаление папок", 0, None),
        "listdir": ("просмотр папки", 0, None),
        "scandir": ("просмотр папки", 0, None),
        "stat": ("чтение метаданных", 0, None),
        "lstat": ("чтение метаданных", 0, None),
        "walk": ("обход папки", 0, None),
        "truncate": ("обрезка файла", 0, None),
        "utime": ("смена времени файла", 0, None),
        "chmod": ("смена прав файла", 0, None),
        "chown": ("смена владельца файла", 0, None),
        "link": ("создание жёсткой ссылки", 0, 1),
        "symlink": ("создание симлинка", 1, None),  # цель может быть вне, путь — внутри
        "readlink": ("чтение симлинка", 0, None),
        "getsize": ("чтение размера", 0, None),
        "getmtime": ("чтение времени файла", 0, None),
        "getctime": ("чтение времени файла", 0, None),
        "getatime": ("чтение времени файла", 0, None),
    }
    for _name, (_what, _idx, _idx2) in _OS_GUARDED.items():
        if not hasattr(_osmod, _name):
            continue
        _orig = getattr(_osmod, _name)

        def _make(_orig=_orig, _what=_what, _idx=_idx, _idx2=_idx2):
            def _guarded(*args, **kwargs):
                if len(args) > _idx:
                    _check(args[_idx], _what)
                if _idx2 is not None and len(args) > _idx2:
                    _check(args[_idx2], _what)
                return _orig(*args, **kwargs)
            return _guarded
        setattr(_osmod, _name, _make())

    # os.open — низкоуровневый доступ к файлу (обход обычного open)
    _orig_os_open = getattr(_osmod, "open", None)
    if _orig_os_open:
        def _guarded_os_open(path, flags, *args, **kwargs):
            write = bool(flags & (_osmod.O_WRONLY | _osmod.O_RDWR | _osmod.O_APPEND |
                                 _osmod.O_CREAT | _osmod.O_TRUNC))
            _check(path, "открытие файла" + (" (запись)" if write else ""))
            return _orig_os_open(path, flags, *args, **kwargs)
        _osmod.open = _guarded_os_open

    _orig_os_system = getattr(_osmod, "system", None)
    if _orig_os_system:
        def _no_system(*a, **k):
            raise _SandboxViolation(
                "Песочница КРАБа: запуск команд оболочки (os.system) запрещён. "
                "Для работы с файлами используйте инструменты агента.")
        _osmod.system = _no_system

    _orig_os_popen = getattr(_osmod, "popen", None)
    if _orig_os_popen:
        def _no_popen(*a, **k):
            raise _SandboxViolation(
                "Песочница КРАБа: запуск команд оболочки (os.popen) запрещён. "
                "Для работы с файлами используйте инструменты агента.")
        _osmod.popen = _no_popen

    # ---------------- запуск программ: os.startfile / exec* / spawn* ----------------
    # Это прямой обход запрета на subprocess: без перехвата агент запускал cmd.exe.
    _exec_msg = ("Песочница КРАБа: запуск внешних программ запрещён. "
                 "Для работы с файлами и данными используйте Python и инструменты агента.")
    for _name in ("execv", "execve", "execvp", "execvpe", "execl", "execlp", "execle",
                  "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle",
                  "spawnlp", "spawnlpe"):
        if hasattr(_osmod, _name):
            def _no_exec(*a, **k):
                raise _SandboxViolation(_exec_msg)
            setattr(_osmod, _name, _no_exec)

    if hasattr(_osmod, "startfile"):
        def _no_startfile(*a, **k):
            raise _SandboxViolation(
                "Песочница КРАБа: запуск программ (os.startfile) запрещён. "
                "Для работы с файлами используйте инструменты агента.")
        _osmod.startfile = _no_startfile

    # ---------------- shutil ----------------
    import shutil as _shutil
    _SHUTIL_GUARDED = ("rmtree", "copy", "copy2", "copyfile", "copytree", "move")
    for _name in _SHUTIL_GUARDED:
        if not hasattr(_shutil, _name):
            continue
        _orig = getattr(_shutil, _name)
        _what = "операция shutil." + _name

        def _make2(_orig=_orig, _what=_what):
            def _guarded(*args, **kwargs):
                for a in args[:2]:
                    if isinstance(a, (str, bytes, os.PathLike)):
                        _check(a, _what)
                return _orig(*args, **kwargs)
            return _guarded
        setattr(_shutil, _name, _make2())

    # ---------------- subprocess / multiprocessing ----------------
    # Заглушка должна оставаться КЛАССОМ: часть стандартной библиотеки
    # (asyncio.windows_utils) делает `class Popen(subprocess.Popen)` — если
    # подставить вместо модуля функцию, падает сам импорт (а не только запуск).
    # Поэтому подменяем модуль на объект-пространство имён с настоящими классами.
    class _BlockedModule:
        _msg = ("Песочница КРАБа: запуск внешних процессов запрещён. "
                "Для работы с файлами и данными используйте Python и инструменты агента.")

        def __getattr__(self, name):
            if name.startswith("__") and name.endswith("__"):
                raise AttributeError(name)
            def _blocked(*a, **k):
                raise _SandboxViolation(self._msg)
            return _blocked

        def __call__(self, *a, **k):
            raise _SandboxViolation(self._msg)

        def __setattr__(self, name, value):
            pass

    class _BlockedPopen:
        """Заглушка класса Popen: наследоваться можно, запускать — нельзя."""
        def __init__(self, *a, **k):
            raise _SandboxViolation(_BlockedModule._msg)

        def __getattr__(self, name):
            if name.startswith("__") and name.endswith("__"):
                raise AttributeError(name)
            def _blocked(*a, **k):
                raise _SandboxViolation(_BlockedModule._msg)
            return _blocked

    class _SubprocessShim:
        """Модуль-подмена subprocess: атрибуты есть, запуск запрещён."""
        Popen = _BlockedPopen
        PIPE = -1
        STDOUT = -2
        DEVNULL = -3

        def __init__(self):
            self._msg = _BlockedModule._msg

        def __getattr__(self, name):
            if name.startswith("__") and name.endswith("__"):
                raise AttributeError(name)
            def _blocked(*a, **k):
                raise _SandboxViolation(self._msg)
            return _blocked

        def __call__(self, *a, **k):
            raise _SandboxViolation(self._msg)

        def __setattr__(self, name, value):
            pass

    _sys.modules["subprocess"] = _SubprocessShim()
    _sys.modules["multiprocessing"] = _BlockedModule()

    # ---------------- ctypes: запрещаем только опасные точки входа ----------------
    # Полный запрет ломает numpy/pandas/matplotlib (они импортируют ctypes для внутренних нужд).
    # Запрещаем способы ЗАГРУЗКИ DLL и доступ к pythonapi — через них обходят перехватчики.
    import ctypes as _ctypes
    _ctypes_msg = ("Песочница КРАБа: загрузка DLL через ctypes запрещена "
                   "(позволяет обойти защитные перехватчики через прямые вызовы WinAPI).")

    class _BlockedDllFactory:
        def __init__(self, names):
            self._names = names
        def __getattr__(self, name):
            if name.startswith("_"):
                raise AttributeError(name)
            raise _SandboxViolation(_ctypes_msg)
        def __call__(self, *a, **k):
            raise _SandboxViolation(_ctypes_msg)

    for _attr in ("CDLL", "WinDLL", "OleDLL", "PyDLL", "windll", "oledll", "pydll",
                  "LibraryLoader", "pythonapi", "python_dll"):
        setattr(_ctypes, _attr, _BlockedDllFactory(_attr))
    del _attr

    # ---------------- реестр Windows: запрещён ----------------
    # Агенту реестр не нужен; доступ к нему позволяет обходить ограничения и читать систему.
    # ЧТЕНИЕ реестра разрешено (matplotlib/platform читают версию Windows),
    # ЗАПИСЬ запрещена (чтобы агент не менял настройки системы).
    _WINREG_WRITE = {
        "SetValue", "SetValueEx", "CreateKey", "CreateKeyEx", "DeleteKey", "DeleteKeyEx",
        "DeleteValue", "DeleteTree", "ReplaceKey", "SaveKey", "RestoreKey", "LoadKey",
        "UnloadKey", "SetKeySecurity", "SetValueSecurity",
    }

    try:
        import winreg as _winreg_real
    except Exception:
        _winreg_real = None

    class _WinregShim:
        _msg = ("Песочница КРАБа: изменение реестра Windows запрещено "
                "(чтение параметров системы разрешено).")

        def __init__(self, real):
            self._real = real

        def __getattr__(self, name):
            if name.startswith("_"):
                raise AttributeError(name)
            if name in _WINREG_WRITE:
                def _blocked(*a, **k):
                    raise _SandboxViolation(_WinregShim._msg)
                return _blocked
            if self._real is None:
                raise AttributeError(name)
            return getattr(self._real, name)

    _sys.modules["winreg"] = _WinregShim(_winreg_real)

    # ---------------- tempfile: только рабочая папка ----------------
    # По умолчанию tempfile пишет в %TEMP% — вне рабочей папки.
    try:
        import tempfile as _tempfile
        _tmpdir = os.path.join(_ROOT, ".tmp")
        os.makedirs(_tmpdir, exist_ok=True)
        _tempfile.tempdir = _tmpdir
    except Exception:
        pass

    # ---------------- sqlite3: файлы БД открываются мимо open() ----------------
    try:
        import sqlite3 as _sqlite3
        _orig_connect = _sqlite3.connect

        def _guarded_connect(database, *a, **k):
            if isinstance(database, (str, bytes, os.PathLike)):
                _check(database, "открытие файла (запись)")
            return _orig_connect(database, *a, **k)
        _sqlite3.connect = _guarded_connect
    except Exception:
        pass

    # ---------------- socket: блокируем сеть ----------------
    import socket as _socket
    _orig_socket_init = _socket.socket.__init__
    _SOCK_ALLOWED_FAMILIES = set()  # сетевые сокеты запрещены полностью
    _socketpair_depth = [0]        # глубина вложенности вызова socketpair()

    def _guarded_socket_init(self, *args, **kwargs):
        # socketpair() — ЛОКАЛЬНЫЙ IPC (asyncio использует его для своей «трубы» между потоками),
        # сеть он не открывает. Поэтому внутри socketpair создание сокета разрешаем.
        if _socketpair_depth[0] > 0:
            return _orig_socket_init(self, *args, **kwargs)
        raise _SandboxViolation(
            "Песочница КРАБа: сетевые соединения из исполняемого кода запрещены. "
            "Для загрузки веб-страниц используйте инструмент fetch_url.")
    _socket.socket.__init__ = _guarded_socket_init

    _orig_socketpair = _socket.socketpair

    def _guarded_socketpair(*a, **k):
        _socketpair_depth[0] += 1
        try:
            return _orig_socketpair(*a, **k)
        finally:
            _socketpair_depth[0] -= 1

    _socket.socketpair = _guarded_socketpair

    # socket.create_connection / getaddrinfo тоже режем (обход через высокоуровневые API)
    def _no_create_connection(*a, **k):
        raise _SandboxViolation("Песочница КРАБа: сетевые соединения запрещены.")
    _socket.create_connection = _no_create_connection

    # ---------------- pathlib: перехватываем только создание Path-объектов с проверкой open/чтения ----------------
    # pathlib.Path.open использует встроенный open (уже перехвачен), os.* вызовы тоже перехвачены.
    # Отдельного патча не требуется, кроме удаления shutil-двойников через import — они уже перекрыты.

    # (не удаляем _check/_in_root — перехватчики держат на них замыкания)

    # ---------------- исполнение пользовательского кода ----------------
    # Этот файл запускается как: python sandbox_guard.py -c "<код>"
    # Аргументы после имени скрипта попадают в sys.argv СКРИПТА — исполняем их здесь.
    if len(_sys.argv) >= 3 and _sys.argv[1] == "-c":
        _user_code = _sys.argv[2]
        g = {"__name__": "__main__", "__file__": "<код агента>"}
        try:
            exec(compile(_user_code, "<код агента>", "exec"), g)
        except SystemExit:
            raise
        except BaseException as _e:
            import traceback as _tb
            _tb.print_exc()
            _sys.exit(1)
