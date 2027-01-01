"""Health of the WANs after the first, for the controller.

The vendored emulator describes the first WAN only: UniFi OS treats a WAN as online when its entry in
`uptime_stats` has an uptime above zero, and the emulator writes that entry for the first WAN alone, so the
second one stays red in the controller even when it has an address and carries traffic. This module adds the
same entry for every other WAN, from a ping that leaves through that WAN's own interface, and the gateway, the
name servers and the latency the emulator gives the first WAN.
"""
import json
import re
import subprocess
import time

EVERY = 60  # seconds between two measurements of a WAN: the controller asks every few seconds
RTT = re.compile(r'= [\d.]+/([\d.]+)/')
LOSS = re.compile(r'([\d.]+)% packet loss')


def _ping(dev, host):
    """-> (latency in ms, loss in percent) of two pings to `host` that leave through `dev`; latency 0: no answer."""
    res = subprocess.run(['ping', '-n', '-q', '-c', '2', '-W', '2', '-I', dev, host], capture_output=True,
                         text=True, timeout=8)
    rtt, loss = RTT.search(res.stdout), LOSS.search(res.stdout)
    return (float(rtt.group(1)) if rtt else 0.0), (float(loss.group(1)) if loss else 100.0)


def probe(dev, target):
    """-> {'latency': ms (0 when nothing came back), 'loss': percent, 'gateway': address or None} through `dev`.
    A host that filters pings must not make the WAN look dead: when `target` does not answer, the gateway of the
    WAN is tried, which shows at least that the link works."""
    out = {'latency': 0.0, 'loss': 100.0, 'gateway': None}
    try:
        routes = json.loads(subprocess.run(['ip', '-j', '-4', 'route', 'show', 'default', 'dev', dev],
                                           capture_output=True, text=True, timeout=5).stdout or '[]')
        hops = sorted((r for r in routes if r.get('gateway')), key=lambda r: r.get('metric', 0))
        out['gateway'] = hops[0]['gateway'] if hops else None
        for host in dict.fromkeys(h for h in (target, out['gateway']) if h):
            latency, loss = _ping(dev, host)
            if latency:
                out.update(latency=latency, loss=loss)
                break
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
    return out


def global_v6(dev):
    """-> ['address/prefix length'] of the global IPv6 addresses `dev` uses: no temporary, deprecated or tentative
    one (the controller shows the address of the WAN, not the ones that come and go)."""
    try:
        res = subprocess.run(['ip', '-j', '-6', 'addr', 'show', 'dev', dev, 'scope', 'global'], capture_output=True,
                             text=True, timeout=5)
        out = []
        for i in json.loads(res.stdout or '[]'):
            for a in i.get('addr_info') or []:
                if a.get('scope') == 'global' and not any(a.get(f) for f in ('temporary', 'deprecated', 'tentative')):
                    out.append('%s/%s' % (a['local'], a.get('prefixlen', 64)))
        return out
    except (subprocess.SubprocessError, OSError, ValueError, KeyError):
        return []


def _ipv6(payload, ports, read6):
    """The emulator gives the IPv6 addresses of a port only when its collector knows them, and the Linux collector
    does not: without them the controller shows no IPv6 address for a WAN, a LAN or a network.
    A port is read on its real interface; a network without a port (a VLAN) is named after its interface."""
    real = {p.get('ifname'): p.get('realif') for p in ports if str(p.get('type')).lower() in ('wan', 'lan')}
    by_name = {e.get('name'): e for e in payload.get('if_table') or []}
    networks = {e.get('name'): e for e in payload.get('network_table') or []}
    for name in set(by_name) | set(networks):
        dev = real.get(name) if name in real else name
        found = read6(dev) if dev else []
        if not found:
            continue
        if name in by_name:
            by_name[name]['ipv6'] = [a.split('/')[0] for a in found]
        if name in networks:
            have = networks[name].setdefault('addresses', [])
            have += [a for a in found if a not in have]


class Cache:
    """Measures at most once every EVERY seconds per interface; the last result is reused in between."""

    def __init__(self, measure=probe, clock=time.monotonic):
        self.measure, self.clock, self.seen = measure, clock, {}

    def __call__(self, dev, target):
        at, value = self.seen.get(dev, (None, None))
        if at is None or self.clock() - at >= EVERY:
            value = self.measure(dev, target)
            self.seen[dev] = (self.clock(), value)
        return value


def add(payload, ports, measure, uptime, read6=global_v6):
    """Complete an inform payload: the IPv6 addresses of every port and network, and the health of the WANs
    listed after the first one in `ports` (the gateway's port table).
    `measure(dev, target)` -> what `probe` returns; `uptime()` -> seconds since boot; `read6(dev)` -> addresses."""
    stats = payload.get('uptime_stats')
    wans = [p for p in ports if str(p.get('type')).lower() == 'wan']
    if isinstance(stats, dict):  # a UniFi OS gateway: the classic USG models describe their WANs otherwise
        _ipv6(payload, ports, read6)
    if not isinstance(stats, dict) or len(wans) < 2:
        return
    first = stats.get(str(wans[0].get('name'))) or stats.get('WAN') or {}
    target = ((first.get('monitors') or [{}])[0]).get('target') or 'ping.ubnt.com'
    by_name = {e.get('name'): e for e in payload.get('if_table') or []}
    networks = {e.get('name'): e for e in payload.get('network_table') or []}
    main = by_name.get(wans[0].get('ifname')) or {}
    for port in wans[1:]:
        entry, ifname = by_name.get(port.get('ifname')) or {}, port.get('ifname')
        has_ip = bool(entry.get('ip')) and bool(port.get('realif'))
        seen = measure(port['realif'], target) if has_ip else {'latency': 0.0, 'loss': 100.0, 'gateway': None}
        reachable = has_ip and seen['latency'] > 0
        monitor = {'target': target, 'type': 'icmp',
                   'availability': round(100 - min(100, max(0, seen['loss'])), 1) if reachable else 0,
                   'latency_average': round(seen['latency'])}
        stats[str(port.get('name'))] = {
            'uptime': uptime() if has_ip else 0, 'availability': monitor['availability'],
            'latency_average': monitor['latency_average'], 'time_period': 300, 'monitors': [monitor],
            'alerting_monitors': [dict(monitor)]}
        extra = {'nameservers': main.get('nameservers', [])}
        if seen.get('gateway'):
            extra['gateways'] = [seen['gateway']]
        for table, key in ((by_name, 'latency'), (networks, None)):
            row = table.get(ifname)
            if row is not None:
                row.update(extra)
                if key:
                    row[key] = monitor['latency_average']
