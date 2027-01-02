"""WAN failover: services/wanFailover -> which WAN carries the default traffic.

The system still configures every WAN, with a default route on each one. tuxgate only probes the links and
covers those routes with two more specific ones (0.0.0.0/1 and 128.0.0.0/1) through the best healthy WAN.
System routes are never changed: removing the two routes gives the system its own choice back.

IPv6 is handled the same way (::/1 and 8000::/1), for the WANs on which UniFi turns it on, with its own health: a
link may well carry one protocol and not the other. Addresses are not translated here: after a switch, clients keep
addresses of the other provider unless UniFi translates them (NAT66).
"""
import ipaddress
import json
import random
import socket
import struct

from . import net
from .dns import HOST
from .pbr import VPN_NAME

HALVES = ('0.0.0.0/1', '128.0.0.0/1')
HALVES6 = ('::/1', '8000::/1')
METRIC = '77'  # tells these routes apart from the static routes, which net.reconcile cleans up
DOWN_AFTER, UP_AFTER = 3, 5  # consecutive probes needed to change the health of a link
FALLBACK_TARGETS = ['1.1.1.1', 'ping.ui.com']
FALLBACK6 = ['2606:4700:4700::1111', '2001:4860:4860::8888']
DEFAULT_SERVER = 'ping.ui.com'  # UniFi's default "Internet Verification Server"
DNS_DOMAIN = 'ui.com'  # UniFi's default domain for "DNS Verification"
DNS_TIMEOUT = 2.0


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
    """-> (hosts to ping, [(DNS server, domain)] to query). Addresses first: names cannot be resolved while the
    active link is down.
    "Internet Verification Server" is the target of the icmp monitors; "DNS Verification" gives the dns monitors,
    a server and a domain each. A verification server chosen in UniFi is the one that decides: the fallback
    targets only stand in for the default server, whose name cannot be resolved while a link is down."""
    health = entry.get('healthSLAModifier') or {}
    ids = set()
    for policy in (udapi.get('sla/policies') or {}).get('policies') or []:
        if policy.get('id') == health.get('policy'):
            for probe in policy.get('probes') or []:
                if probe.get('id') == health.get('probe'):
                    ids.update(probe.get('monitors') or [])
    monitors = [m for m in (udapi.get('sla/monitors') or {}).get('monitors') or [] if m.get('id') in ids]
    found, dns = [], []
    for m in monitors + list(entry.get('monitors') or []):  # older controllers: monitors inside the entry
        target = str(m.get('target'))
        if m.get('type') == 'dns':  # the older controllers do not send these
            domain = str(m.get('domain') or DNS_DOMAIN)
            if _is_ip(target) and HOST.fullmatch(domain) and (target, domain) not in dns:
                dns.append((target, domain))
        elif (_is_ip(target) or HOST.fullmatch(target)) and not target.startswith('-') and target not in found:
            found.append(target)
    custom = any(t != DEFAULT_SERVER for t in found)
    if not custom and not any(_is_ip(t) for t in found):
        found += [t for t in FALLBACK_TARGETS if t not in found]
    return sorted(found, key=lambda t: not _is_ip(t))[:4], dns[:4]


def _targets6(targets):
    """IPv6 hosts to ping, from the IPv4 ones: a server chosen in UniFi by name or IPv6 address decides; an IPv4
    address says nothing about IPv6, and neither does the default server."""
    chosen = []
    for t in targets:
        if t not in FALLBACK_TARGETS and t != DEFAULT_SERVER and not _is_ip(t):
            chosen.append(t)
    return chosen or list(FALLBACK6)


def _has_ipv6(udapi, uid):
    return any(a.get('version') == 'v6' for i in udapi.get('interfaces') or []
               if (i.get('identification') or {}).get('id') == uid for a in i.get('addresses') or [])


def wanted(udapi, ifmap, warnings):
    """-> [{'dev', 'targets', 'dns', 'targets6' when the WAN has IPv6}] in priority order; empty when there is nothing
    to fail over."""
    conf = _conf(udapi)
    entries = [e for e in conf.get('wanInterfaces') or [] if not VPN_NAME.match(_ident(e.get('interface')))]
    if not conf.get('enabled') or len(entries) < 2:
        return []
    out = []
    for e in sorted(entries, key=lambda e: (int(e.get('metric', 1)), -int(e.get('weight', 0)))):
        uid = _ident(e.get('interface'))
        try:
            targets, dns = _targets(udapi, e)
            entry = {'dev': ifmap(uid), 'targets': targets, 'dns': [list(d) for d in dns]}
            if _has_ipv6(udapi, uid):
                entry['targets6'] = _targets6(targets)
            out.append(entry)
        except KeyError:
            warnings.append('WAN failover: %s has no interface in [ports], left out' % uid[:20])
    if any(g.get('algorithm') != 'single' or len(g.get('interfaces') or []) > 1
           for g in conf.get('failoverGroups') or []):
        warnings.append('WAN load balancing is not handled: one WAN at a time, by priority')
    if len(out) < 2:
        return []
    warnings.append('WAN failover: the system must give each WAN its own default route')
    if sum('targets6' in w for w in out) > 1:
        warnings.append('IPv6 failover: public addresses belong to one provider, after a switch they only work where '
                        'UniFi translates them (NAT66)')
    return out


def dns_query(dev, server, domain, timeout=None):
    """-> the answer of `server` to an A query for `domain` sent through `dev`, when it holds at least one record;
    else None."""
    labels = domain.rstrip('.').split('.')
    if not all(0 < len(label) < 64 for label in labels):
        return None
    ident = random.getrandbits(16)
    query = struct.pack('>HHHHHH', ident, 0x0100, 1, 0, 0, 0)  # recursion desired, one question
    query += b''.join(bytes([len(label)]) + label.encode('ascii') for label in labels)
    query += b'\0' + struct.pack('>HH', 1, 1)  # type A, class IN
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
            sock.settimeout(timeout or DNS_TIMEOUT)
            sock.sendto(query, (server, 53))
            data, peer = sock.recvfrom(1500)
    except (OSError, UnicodeError):
        return None
    ok = (peer[0] == server and len(data) >= 12 and struct.unpack('>H', data[:2])[0] == ident
          and bool(data[2] & 0x80) and data[3] & 0x0F == 0 and struct.unpack('>H', data[6:8])[0] > 0)
    return data if ok else None


def dns_ok(dev, server, domain, timeout=None):
    """True when `server` answers an A query for `domain` sent through `dev` with at least one record."""
    return dns_query(dev, server, domain, timeout) is not None


class Monitor:
    def __init__(self, log):
        self.log = log
        self.health = {}  # device -> [up, probes in a row that disagree with it]
        # None: unknown (start), False: system routing, else the chosen device; one choice per IP version
        self.active = {4: None, 6: None}

    @staticmethod
    def _probe(dev, targets, dns=()):
        """A link is up when one ping or one DNS query gets an answer."""
        return (any(net.run(['ping', '-n', '-q', '-c', '1', '-W', '2', '-I', dev, t], check=False).returncode == 0
                    for t in targets)
                or any(dns_ok(dev, server, domain) for server, domain in dns))

    def _up(self, dev, targets, dns=(), family=4):
        state = self.health.setdefault((dev, family), [True, 0])
        if self._probe(dev, targets, dns) == state[0]:
            state[1] = 0
        else:
            state[1] += 1
            if state[1] >= (DOWN_AFTER if state[0] else UP_AFTER):
                state[:] = [not state[0], 0]
                self.log('WAN %s is %s%s' % (dev, 'up' if state[0] else 'down', ' for IPv6' if family == 6 else ''))
        return state[0]

    @staticmethod
    def _next_hop(dev, family=4):
        """Arguments of the system's own default route through `dev`, or None."""
        res = net.run(['ip', '-j', '-%d' % family, 'route', 'show', 'default', 'dev', dev], check=False)
        for r in json.loads(res.stdout.strip() or '[]'):
            if str(r.get('protocol')) != net.ROUTE_PROTO:
                return (['via', r['gateway']] if r.get('gateway') else []) + ['dev', dev]
        return None

    def run(self, wans):
        """One pass: probe every WAN, then point the traffic at the best one, for each IP version."""
        self._run(4, [(w['dev'], w['targets'], w.get('dns') or ()) for w in wans])
        self._run(6, [(w['dev'], w['targets6'], ()) for w in wans if w.get('targets6')])

    def _run(self, family, wans):
        ip, halves = (['ip'], HALVES) if family == 4 else (['ip', '-6'], HALVES6)
        name = 'default traffic' if family == 4 else 'IPv6 default traffic'
        best = None
        for dev, targets, dns in wans:
            up = self._up(dev, targets, dns, family)  # all of them: to see a better link come back
            hop = self._next_hop(dev, family) if up and best is None else None
            if hop:
                best = (dev, hop)
        if best is None:  # nothing usable (or no failover): leave the system's routing alone
            if self.active[family] is not False:
                for half in halves:
                    net.run(ip + ['route', 'del', half, 'metric', METRIC, 'proto', net.ROUTE_PROTO], check=False)
                self.active[family] = False
            return
        dev, hop = best
        for half in halves:
            net.run(ip + ['route', 'replace', half] + hop + ['metric', METRIC, 'proto', net.ROUTE_PROTO])
        if dev != self.active[family]:
            self.log('%s goes through %s' % (name, dev))
            if self.active[family]:
                self._forget(self.active[family], family)
            self.active[family] = dev

    def _forget(self, dev, family=4):
        """Drop the connections translated to the old WAN's address: they cannot survive on another link."""
        for cidr in (net.live().get(dev) or {}).get('v%d' % family, []):
            try:
                net.run(['conntrack', '-D'] + (['-f', 'ipv6'] if family == 6 else [])
                        + ['--reply-dst', cidr.split('/')[0]], check=False)
            except OSError:
                self.log('conntrack not found: old connections expire on their own')
                return
