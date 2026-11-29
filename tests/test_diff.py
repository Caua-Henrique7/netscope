from netscope.diff import diff_scans, has_changes


def _host(ip, ports, asset_key=None):
    return {
        "ip": ip,
        "asset_key": asset_key,
        "ports": [{"port": p, "proto": "tcp", "service": s} for p, s in ports],
    }


def _scan(hosts, ports_spec="top", targets=("10.0.0.0/24",), scan_id=1):
    return {"id": scan_id, "name": None, "started_at": "t",
            "ports_spec": ports_spec, "targets_input": list(targets), "hosts": hosts}


def test_no_changes():
    scan = _scan([_host("10.0.0.1", [(22, "ssh")])])
    assert has_changes(diff_scans(scan, scan)) is False


def test_new_and_gone_hosts():
    a = _scan([_host("10.0.0.1", [(22, "ssh")])])
    b = _scan([_host("10.0.0.2", [(80, "http")])])
    result = diff_scans(a, b)
    assert [h["ip"] for h in result["new_hosts"]] == ["10.0.0.2"]
    assert [h["ip"] for h in result["gone_hosts"]] == ["10.0.0.1"]
    assert has_changes(result)


def test_opened_closed_and_service_change():
    a = _scan([_host("10.0.0.1", [(22, "ssh"), (80, "http")])])
    b = _scan([_host("10.0.0.1", [(22, "ssh"), (443, "https")])])
    changed = diff_scans(a, b)["changed_hosts"][0]
    assert changed["opened"] == [443]
    assert changed["closed"] == [80]


def test_service_change_detected():
    a = _scan([_host("10.0.0.1", [(8080, "http")])])
    b = _scan([_host("10.0.0.1", [(8080, "proxy")])])
    changed = diff_scans(a, b)["changed_hosts"][0]
    assert changed["changed"] == [{"port": 8080, "old": "http", "new": "proxy"}]


def test_moved_host_same_asset_new_ip():
    a = _scan([_host("10.0.0.50", [(22, "ssh")], asset_key="ssh:SHA256:abc")])
    b = _scan([_host("10.0.0.73", [(22, "ssh")], asset_key="ssh:SHA256:abc")])
    result = diff_scans(a, b)
    assert result["new_hosts"] == []
    assert result["gone_hosts"] == []
    moved = result["moved_hosts"][0]
    assert moved["old_ip"] == "10.0.0.50"
    assert moved["new_ip"] == "10.0.0.73"
    assert has_changes(result)


def test_warnings_on_scope_change():
    a = _scan([_host("10.0.0.1", [(22, "ssh")])], ports_spec="top")
    b = _scan([_host("10.0.0.1", [(22, "ssh")])], ports_spec="full")
    assert diff_scans(a, b)["warnings"]