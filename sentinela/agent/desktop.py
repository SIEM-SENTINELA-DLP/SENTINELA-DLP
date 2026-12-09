"""Integração com o desktop: clipboard, app em foco e notificações (Windows/macOS/Linux)."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from typing import Optional

SYSTEM = platform.system()


# --------------------------------------------------------------------------- #
# Clipboard
# --------------------------------------------------------------------------- #
class Clipboard:
    name = "none"

    def available(self) -> bool:
        return False

    def sequence(self) -> Optional[int]:
        """Número de sequência do clipboard (Windows) para evitar leituras desnecessárias."""
        return None

    def get(self) -> Optional[str]:
        return None

    def set(self, text: str) -> None:
        pass

    def clear(self) -> None:
        self.set("")


class _CmdClipboard(Clipboard):
    def __init__(self, get_cmd: list[str], set_cmd: list[str], name: str):
        self.get_cmd, self.set_cmd, self.name = get_cmd, set_cmd, name

    def available(self) -> bool:
        return shutil.which(self.get_cmd[0]) is not None

    def get(self) -> Optional[str]:
        try:
            out = subprocess.run(self.get_cmd, capture_output=True, timeout=2, check=False)
            return out.stdout.decode("utf-8", errors="replace") if out.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def set(self, text: str) -> None:
        try:
            subprocess.run(self.set_cmd, input=text.encode(), timeout=2, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass


class _WinClipboard(Clipboard):
    name = "win32"
    CF_UNICODETEXT = 13

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.ct = ctypes
        self.u32 = ctypes.WinDLL("user32", use_last_error=True)
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.u32.OpenClipboard.argtypes = [wintypes.HWND]
        self.u32.GetClipboardData.restype = wintypes.HANDLE
        self.u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        self.u32.SetClipboardData.restype = wintypes.HANDLE
        self.u32.GetClipboardSequenceNumber.restype = wintypes.DWORD
        self.k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        self.k32.GlobalLock.restype = wintypes.LPVOID
        self.k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        self.k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        self.k32.GlobalAlloc.restype = wintypes.HGLOBAL

    def available(self) -> bool:
        return True

    def sequence(self) -> Optional[int]:
        return int(self.u32.GetClipboardSequenceNumber())

    def get(self) -> Optional[str]:
        if not self.u32.OpenClipboard(None):
            return None
        try:
            h = self.u32.GetClipboardData(self.CF_UNICODETEXT)
            if not h:
                return None
            p = self.k32.GlobalLock(h)
            if not p:
                return None
            try:
                return self.ct.wstring_at(p)
            finally:
                self.k32.GlobalUnlock(h)
        finally:
            self.u32.CloseClipboard()

    def set(self, text: str) -> None:
        data = text.encode("utf-16-le") + b"\x00\x00"
        if not self.u32.OpenClipboard(None):
            return
        try:
            self.u32.EmptyClipboard()
            if text:
                h = self.k32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
                p = self.k32.GlobalLock(h)
                self.ct.memmove(p, data, len(data))
                self.k32.GlobalUnlock(h)
                self.u32.SetClipboardData(self.CF_UNICODETEXT, h)
        finally:
            self.u32.CloseClipboard()


def get_clipboard() -> Clipboard:
    if SYSTEM == "Windows":
        try:
            return _WinClipboard()
        except Exception:
            return Clipboard()
    if SYSTEM == "Darwin":
        return _CmdClipboard(["pbpaste"], ["pbcopy"], "pbpaste")
    candidates = []
    if os.environ.get("WAYLAND_DISPLAY"):
        candidates.append(_CmdClipboard(["wl-paste", "--no-newline"], ["wl-copy"], "wl-clipboard"))
    if os.environ.get("DISPLAY"):
        candidates.append(_CmdClipboard(["xclip", "-selection", "clipboard", "-o"], ["xclip", "-selection", "clipboard"], "xclip"))
        candidates.append(_CmdClipboard(["xsel", "--clipboard", "--output"], ["xsel", "--clipboard", "--input"], "xsel"))
    for c in candidates:
        if c.available():
            return c
    return Clipboard()


# --------------------------------------------------------------------------- #
# App em foco (nome do processo + título da janela)
# --------------------------------------------------------------------------- #
def foreground_app() -> tuple[str, str]:
    """(nome do processo, título da janela). Título de navegador inclui o site (ex.: 'ChatGPT - Google Chrome')."""
    try:
        if SYSTEM == "Windows":
            import ctypes
            from ctypes import wintypes
            import psutil
            u32 = ctypes.WinDLL("user32")
            hwnd = u32.GetForegroundWindow()
            pid = wintypes.DWORD()
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            length = u32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            u32.GetWindowTextW(hwnd, buf, length + 1)
            name = psutil.Process(pid.value).name() if pid.value else ""
            return name, buf.value
        if SYSTEM == "Darwin":
            script = ('tell application "System Events" to set p to first application process whose frontmost is true\n'
                      'set t to ""\ntry\nset t to name of front window of p\nend try\nreturn (name of p) & "|" & t')
            out = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=2, text=True)
            name, _, title = out.stdout.strip().partition("|")
            return name, title
        if shutil.which("xdotool") and os.environ.get("DISPLAY"):
            title = subprocess.run(["xdotool", "getactivewindow", "getwindowname"], capture_output=True, timeout=2, text=True).stdout.strip()
            pid = subprocess.run(["xdotool", "getactivewindow", "getwindowpid"], capture_output=True, timeout=2, text=True).stdout.strip()
            name = ""
            if pid.isdigit():
                import psutil
                name = psutil.Process(int(pid)).name()
            return name, title
    except Exception:
        pass
    return "", ""


# --------------------------------------------------------------------------- #
# Notificação ao usuário (não bloqueante, best-effort)
# --------------------------------------------------------------------------- #
def notify_user(title: str, message: str) -> None:
    try:
        if SYSTEM == "Windows":
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms;"
                "$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Shield;"
                f"$n.BalloonTipTitle={_ps_quote(title)};$n.BalloonTipText={_ps_quote(message)};"
                "$n.Visible=$true;$n.ShowBalloonTip(8000);Start-Sleep 9;$n.Dispose()"
            )
            subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        elif SYSTEM == "Darwin":
            subprocess.Popen(["osascript", "-e", f"display notification {_as_quote(message)} with title {_as_quote(title)}"])
        elif shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-u", "critical", "-a", "Sentinela DLP", title, message])
        else:
            sys.stderr.write(f"[sentinela] {title}: {message}\n")
    except OSError:
        pass


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _as_quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
