import socket

from netscope.cli import main
from netscope.storage import Store


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_scan_localhost_returns_zero():
    port = _free_port()
    assert main(["scan", "127.0.0.1", "-p", str(port), "--no-dns", "-q", "--no-save"]) == 0


def test_public_is_blocked():
    assert main(["scan", "8.8.8.8", "-p", "80", "-q", "--no-save"]) == 2


def test_no_targets_errors():
    assert main(["scan", "-q", "--no-save"]) == 2


def test_invalid_ports_errors():
    assert main(["scan", "127.0.0.1", "-p", "abc", "-q", "--no-save"]) == 2


def test_scan_saves_to_history(tmp_path):
    db = str(tmp_path / "db.sqlite")
    port = _free_port()
    assert main(["scan", "127.0.0.1", "-p", str(port), "--no-dns", "-q", "--db", db]) == 0
    store = Store(db)
    assert len(store.list_scans()) == 1
    store.close()


def test_history_show_diff_commands(tmp_path):
    db = str(tmp_path / "db.sqlite")

    def _scan(name):
        return {
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00",
            "name": name, "targets_input": ["127.0.0.1"], "ports_spec": "top",
            "duration_s": 0.1, "version": "0.1.0",
            "stats": {"addresses_scanned": 1, "hosts_up": 1, "open_ports": 0},
            "hosts": [{"ip": "127.0.0.1", "hostname": None, "latency_ms": 1.0,
                       "ports": [], "closed": 1, "filtered": 0,
                       "identity": None, "asset_key": None}],
        }

    store = Store(db)
    store.save_scan(_scan("a"))
    store.save_scan(_scan("b"))
    store.close()

    assert main(["history", "--db", db]) == 0
    assert main(["show", "last", "--db", db]) == 0
    assert main(["diff", "prev", "last", "--db", db]) == 0
    assert main(["show", "999", "--db", db]) == 2