"""WAN failover: services/wanFailover -> which WAN carries the default traffic.

The system still configures every WAN, with a default route on each one. tuxgate only probes the links and
covers those routes with two more specific ones (0.0.0.0/1 and 128.0.0.0/1) through the best healthy WAN.
System routes are never changed: removing the two routes gives the system its own choice back.
"""
import ipaddress
import json

from . import net
from .dns import HOST
from .pbr import VPN_NAME

HALVES = ('0.0.0.0/1', '128.0.0.0/1')
METRIC = '77'  # tells these routes apart from the static routes, which net.reconcile cleans up
DOWN_AFTER, UP_AFTER = 3, 5  # consecutive probes needed to change the health of a link
FALLBACK_TARGETS = ['1.1.1.1', 'ping.ui.com']


def _ident(value):
    return str(value.get('id') if isinstance(value, dict) else value)


def _conf(udapi):
    return (udapi.get('services') or {}).get('wanFailover') or {}


def uids(udapi, cfg):
    """UniFi names of every WAN: tuxgate must never configure these interfaces or their VLANs.
    VPN clients are listed in wanFailover too, but they are not WAN ports."""
    names = {_ident(e.get('interface')) for e in _conf(udapi).get('wanInterfaces') or []}
    return {cfg.wan} | {n for n in names if not VPN_NAME.match(n)}


def _is_ip(value):
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _targets(udapi, entry):
    """Hosts to ping. Addresses first: names cannot be resolved while the active link is down."""
    health = entry.get('healthSLAModifier') or {}
    ids = set()
    for policy in (udapi.get('sla/policies') or {}).get('policies') or []:
        if policy.get('id') == health.get('policy'):
            for probe in policy.get('probes') or []:
                if probe.get('id') == health.get('probe'):
                    ids.update(probe.get('monitors') or [])
    monitors = [m for m in (udapi.get('sla/monitors') or {}).get('monitors') or [] if m.get('id') in ids]
    found = []
    for m in monitors + list(entry.get('monitors') or []):  # older controllers: monitors inside the entry
        target = str(m.get('target'))
        if (_is_ip(target) or HOST.fullmatch(target)) and not target.startswith('-') and target not in found:
            found.append(target)
    if not any(_is_ip(t) for t in found):
        found += [t for t in FALLBACK_TARGETS if t not in found]
    return sorted(found, key=lambda t: not _is_ip(t))[:4]


def wanted(udapi, ifmap, warnings):
    """-> [{'dev', 'targets'}] in priority order; empty when there is nothing to fail over."""
    conf = _conf(udapi)
    entries = [e for e in conf.get('wanInterfaces') or [] if not VPN_NAME.match(_ident(e.get('interface')))]
    if not conf.get('enabled') or len(entries) < 2:
        return []
    out = []
    for e in sorted(entries, key=lambda e: (int(e.get('metric', 1)), -int(e.get('weight', 0)))):
        uid = _ident(e.get('interface'))
        try:
            out.append({'dev': ifmap(uid), 'targets': _targets(udapi, e)})
        except KeyError:
            warnings.append('WAN failover: %s has no interface in [ports], left out' % uid[:20])
    if any(g.get('algorithm') != 'single' or len(g.get('interfaces') or []) > 1
           for g in conf.get('failoverGroups') or []):
        warnings.append('WAN load balancing is not handled: one WAN at a time, by priority')
    if len(out) < 2:
        return []
    warnings.append('WAN failover is IPv4 only; the system must give each WAN its own default route')
    return out


class Monitor:
    def __init__(self, log):
        self.log = log
        self.health = {}  # device -> [up, probes in a row that disagree with it]
        self.active = None  # None: unknown (start), False: system routing, else the chosen device

    @staticmethod
    def _probe(dev, targets):
        return any(net.run(['ping', '-n', '-q', '-c', '1', '-W', '2', '-I', dev, t], check=False).returncode == 0
                   for t in targets)

    def _up(self, dev, targets):
        state = self.health.setdefault(dev, [True, 0])
        if self._probe(dev, targets) == state[0]:
            state[1] = 0
        else:
            state[1] += 1
            if state[1] >= (DOWN_AFTER if state[0] else UP_AFTER):
                state[:] = [not state[0], 0]
                self.log('WAN %s is %s' % (dev, 'up' if state[0] else 'down'))
        return state[0]

    @staticmethod
    def _next_hop(dev):
        """Arguments of the system's own default route through `dev`, or None."""
        res = net.run(['ip', '-j', '-4', 'route', 'show', 'default', 'dev', dev], check=False)
        for r in json.loads(res.stdout.strip() or '[]'):
            if str(r.get('protocol')) != net.ROUTE_PROTO:
                return (['via', r['gateway']] if r.get('gateway') else []) + ['dev', dev]
        return None

    def run(self, wans):
        """One pass: probe every WAN, then point the traffic at the best one."""
        best = None
        for w in wans:
            up = self._up(w['dev'], w['targets'])  # probe them all, to know when a better link comes back
            hop = self._next_hop(w['dev']) if up and best is None else None
            if hop:
                best = (w['dev'], hop)
        if best is None:  # nothing usable (or no failover): leave the system's routing alone
            if self.active is not False:
                for half in HALVES:
                    net.run(['ip', 'route', 'del', half, 'metric', METRIC, 'proto', net.ROUTE_PROTO], check=False)
                self.active = False
            return
        dev, hop = best
        for half in HALVES:
            net.run(['ip', 'route', 'replace', half] + hop + ['metric', METRIC, 'proto', net.ROUTE_PROTO])
        if dev != self.active:
            self.log('default traffic goes through %s' % dev)
            if self.active:
                self._forget(self.active)
            self.active = dev

    def _forget(self, dev):
        """Drop the connections translated to the old WAN's address: they cannot survive on another link."""
        for cidr in (net.live().get(dev) or {}).get('v4', []):
            try:
                net.run(['conntrack', '-D', '--reply-dst', cidr.split('/')[0]], check=False)
            except OSError:
                self.log('conntrack not found: old connections expire on their own')
                return
