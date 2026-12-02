# -*- coding: utf-8 -*-
"""Sentinel 桌面客户端入口 —— 本地服务 + 原生窗口

启动流程：后台线程拉起 FastAPI → 等待端口就绪 → pywebview 打开应用窗口。
打包为 exe 后双击即用，无需浏览器。
"""
from __future__ import annotations

import socket
import sys
import threading
import time
import traceback
from pathlib import Path

if getattr(sys, "frozen", False):
    ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    LOG_PATH = Path(sys.executable).parent / "aegisscan_error.log"
else:
    ROOT = Path(__file__).resolve().parent.parent
    LOG_PATH = ROOT / "aegisscan_error.log"
sys.path.insert(0, str(ROOT))

# ---- 关键修复：windowed 模式下 sys.stdout/stderr 为 None ----
# PyInstaller --windowed 不分配控制台，而 uvicorn 配置日志时会调用
# sys.stdout.isatty()，直接 NoneType 崩溃。必须注入哑流。
if sys.stdout is None or sys.stderr is None:
    import io

    class _NullStream(io.TextIOBase):
        def write(self, s):  # noqa: D401
            return len(s)

        def isatty(self):
            return False

        def flush(self):
            pass

    if sys.stdout is None:
        sys.stdout = _NullStream()
    if sys.stderr is None:
        sys.stderr = _NullStream()


def _write_log(text: str) -> None:
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}]\n{text}\n")
    except Exception:  # noqa: BLE001
        pass


def _excepthook(tp, val, tb):
    _write_log("".join(traceback.format_exception(tp, val, tb)))


sys.excepthook = _excepthook
threading.excepthook = lambda a: _write_log(
    "".join(traceback.format_exception(a.exc_type, a.exc_value, a.exc_traceback)))

HOST = "127.0.0.1"
PORT = 8787


def _wait_port(timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, PORT), 0.3):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def main() -> None:
    try:
        _write_log(f"startup frozen={getattr(sys, 'frozen', False)} root={ROOT}")
        from app.server import serve

        threading.Thread(target=serve, args=(HOST, PORT), daemon=True).start()
        if not _wait_port():
            _write_log("[!] 本地服务启动超时")

        import webview
        _write_log("webview imported")
        webview.create_window(
            "Sentinel · 反爬风控体检",
            f"http://{HOST}:{PORT}",
            width=1320, height=860, min_size=(1080, 700),
            background_color="#070b14",
        )
        webview.start()
    except Exception:  # noqa: BLE001
        _write_log(traceback.format_exc())
        raise


if __name__ == "__main__":
    main()
