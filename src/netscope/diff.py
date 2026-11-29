"""Comparação entre dois scans: o que apareceu, sumiu, mudou ou trocou de IP."""

from __future__ import annotations


def _ports_map(host: dict) -> dict[int, dict]:
    return {record["port"]: record for record in host["ports"]}


def _port_changes(old: dict, new: dict) -> tuple[list[int], list[int], list[dict]]:
    ports_old = _ports_map(old)
    ports_new = _ports_map(new)
    opened = sorted(set(ports_new) - set(ports_old))
    closed = sorted(set(ports_old) - set(ports_new))
    changed = []
    for port in sorted(set(ports_old) & set(ports_new)):
        before = ports_old[port].get("service")
        after = ports_new[port].get("service")
        if before != after:
            changed.append({"port": port, "old": before, "new": after})
    return opened, closed, changed


def _summary(scan: dict) -> dict:
    return {"id": scan.get("id"), "name": scan.get("name"), "started_at": scan.get("started_at")}


def diff_scans(a: dict, b: dict) -> dict:
    hosts_a = {host["ip"]: host for host in a["hosts"]}
    hosts_b = {host["ip"]: host for host in b["hosts"]}
    assets_a = {host["asset_key"]: host for host in a["hosts"] if host.get("asset_key")}
    assets_b = {host["asset_key"]: host for host in b["hosts"] if host.get("asset_key")}

    warnings = []
    if a.get("ports_spec") != b.get("ports_spec"):
        warnings.append(
            f"as portas escaneadas diferem ({a.get('ports_spec')} vs {b.get('ports_spec')}): "
            "portas 'fechadas' podem ser só fora do escopo"
        )
    if sorted(a.get("targets_input", [])) != sorted(b.get("targets_input", [])):
        warnings.append("os alvos diferem entre os scans: hosts novos ou sumidos podem ser mudança de escopo")

    moved = []
    moved_ips_a: set[str] = set()
    moved_ips_b: set[str] = set()
    for key, host_b in assets_b.items():
        host_a = assets_a.get(key)
        if host_a and host_a["ip"] != host_b["ip"]:
            opened, closed, changed = _port_changes(host_a, host_b)
            moved.append({
                "asset_key": key,
                "old_ip": host_a["ip"],
                "new_ip": host_b["ip"],
                "opened": opened,
                "closed": closed,
                "changed": changed,
            })
            moved_ips_a.add(host_a["ip"])
            moved_ips_b.add(host_b["ip"])

    new_hosts = [
        {"ip": ip, "open_ports": [record["port"] for record in hosts_b[ip]["ports"]]}
        for ip in sorted(set(hosts_b) - set(hosts_a))
        if ip not in moved_ips_b
    ]
    gone_hosts = [
        {"ip": ip, "open_ports": [record["port"] for record in hosts_a[ip]["ports"]]}
        for ip in sorted(set(hosts_a) - set(hosts_b))
        if ip not in moved_ips_a
    ]

    changed_hosts = []
    for ip in sorted(set(hosts_a) & set(hosts_b)):
        opened, closed, changed = _port_changes(hosts_a[ip], hosts_b[ip])
        if opened or closed or changed:
            changed_hosts.append({"ip": ip, "opened": opened, "closed": closed, "changed": changed})

    return {
        "a": _summary(a),
        "b": _summary(b),
        "warnings": warnings,
        "new_hosts": new_hosts,
        "gone_hosts": gone_hosts,
        "moved_hosts": moved,
        "changed_hosts": changed_hosts,
    }


def has_changes(diff: dict) -> bool:
    return bool(
        diff["new_hosts"] or diff["gone_hosts"] or diff["moved_hosts"] or diff["changed_hosts"]
    )