"""Interfaces, VLAN, ponts et routes : état voulu, puis réconciliation avec iproute2.

WAN interfaces are never configured here: the system owns them (failover only adds routes, see wan.py).
Seuls les objets créés par ce programme (mémorisés dans l'état) sont supprimés.
"""
import ipaddress
import json
import subprocess

from . import ipsec, openvpn, pbr, switch, vpn, wan
from .config import IFNAME

ROUTE_PROTO = '99'


class NetError(Exception):
    pass


def run(cmd, check=True, stdin=None):
    r = subprocess.run(cmd, capture_output=True, text=True, input=stdin, timeout=60)
    if check and r.returncode:
        raise NetError('%s : %s' % (' '.join(cmd), (r.stderr or r.stdout).strip()))
    return r


class IfMap:
    """Nom UniFi (eth0, eth0.20, br20) -> nom Linux."""

    def __init__(self, ports, interfaces):
        self.names = dict(ports)
        self.names['lo'] = 'lo'
        # switches first: VLAN interfaces are named after them
        for i in sorted(interfaces, key=lambda i: (i.get('identification') or {}).get('type') != 'switch'):
            ident = i.get('identification') or {}
            uid, kind = str(ident.get('id')), ident.get('type')
            if uid in self.names:
                continue
            if kind in ('bridge', 'switch'):
                self.names[uid] = uid
            elif kind == 'vlan':
                v = i.get('vlan') or {}
                parent = self.names.get(str((v.get('interface') or {}).get('id')))
                if parent:
                    name = '%s.%d' % (parent, int(v['id']))
                    if len(name) > 15:
                        name = '%s.%d' % (parent[:10], int(v['id']))
                    self.names[uid] = name

    def __call__(self, uid):
        name = self.names.get(uid)
        if name is None or not IFNAME.fullmatch(name):
            raise KeyError(uid)
        return name


def wanted(udapi, cfg, warnings):
    """-> (ifmap, links) ; links = liste ordonnée de dictionnaires (VLAN avant les ponts)."""
    interfaces = udapi.get('interfaces') or []
    ifmap = IfMap(cfg.ports, interfaces)
    for name in list(vpn.names(udapi)) + list(ipsec.names(udapi)) + list(openvpn.names(udapi)):
        ifmap.names.setdefault(name, name)
    vlans, bridges, seen = [], [], set()
    wans = wan.uids(udapi, cfg)
    switches = {}
    disabled = {str((i.get('identification') or {}).get('id')) for i in interfaces
                if not (i.get('status') or {}).get('enabled', True)}
    for i in interfaces:
        ident = i.get('identification') or {}
        uid = str(ident.get('id'))
        if ident.get('type') != 'switch' or uid in disabled:
            continue
        link = switches[uid] = {'name': ifmap(uid), 'kind': 'switch', 'members': [], 'vlans': {}, 'self': [],
                                'addrs': []}
        for port, tags in switch.ports(i, uid):
            if port in disabled:
                continue
            if port not in cfg.ports:
                warnings.append('%s: port %s has no interface in [ports], ignored' % (uid, port))
                continue
            link['members'].append(cfg.ports[port])
            link['vlans'][cfg.ports[port]] = tags
    for i in interfaces:
        ident = i.get('identification') or {}
        uid, kind = str(ident.get('id')), ident.get('type')
        enabled = (i.get('status') or {}).get('enabled', True)
        v4, v6 = [], []
        is_wan = uid in wans or uid.split('.')[0] in wans
        for a in i.get('addresses') or []:
            if uid == 'lo':
                continue
            if a.get('version') != 'v4':
                ip6 = ipaddress.ip_interface(a['cidr']) if a.get('type') == 'static' and a.get('cidr') else None
                if ip6 is not None and not is_wan and ip6.version == 6 and not ip6.ip.is_link_local:
                    v6.append(str(ip6))  # the prefix is advertised; addresses added by anything else are never removed
                elif not (uid in wans and kind in ('ethernet', 'vlan') and a.get('version') == 'v6'
                          and a.get('type') == 'dynamic' and a.get('origin') == 'dhcp'):  # DHCPv6: wanif handles it
                    warnings.append('%s : adresse IPv6 non gérée' % uid)
            elif a.get('type') == 'static':
                v4.append(str(ipaddress.ip_interface(a['cidr'])))
            elif uid not in wans:
                warnings.append('%s : adressage « %s » non géré' % (uid, a.get('type')))
        if is_wan:
            if kind not in ('ethernet', 'vlan'):  # Ethernet and VLAN WANs are configured by wanif
                warnings.append('%s : réglages WAN non appliqués, le WAN reste géré par le système' % uid)
            continue
        if kind in ('loopback', 'switch') or not enabled:
            continue
        if kind == 'ethernet':
            if uid not in cfg.ports:
                warnings.append('%s : port sans interface dans [ports], ignoré' % uid)
            continue
        if kind == 'vlan':
            vid = int(i['vlan']['id'])
            parent = str(i['vlan']['interface']['id'])
            if not 1 <= vid <= 4094:
                raise NetError('VLAN invalide : %s' % vid)
            if parent in switches:
                switches[parent]['self'].append(vid)
            elif parent not in cfg.ports:
                warnings.append('%s: parent interface %s is missing, ignored' % (uid, parent))
                continue
            vlans.append({'name': ifmap(uid), 'kind': 'vlan', 'parent': ifmap(parent), 'vid': vid, 'addrs': v4,
                          'addrs6': v6})
        elif kind == 'bridge':
            members = []
            for m in (i.get('bridge') or {}).get('interfaces') or []:
                try:
                    members.append(ifmap(str(m['id'])))
                except KeyError:
                    warnings.append('%s : membre %s inconnu, ignoré' % (uid, m.get('id')))
            bridges.append({'name': ifmap(uid), 'kind': 'bridge', 'members': members, 'addrs': v4, 'addrs6': v6})
        elif kind == 'tunnel':  # the VTI interfaces of IPsec tunnels: see ipsec.wanted
            continue
        else:
            warnings.append('%s : type d\'interface « %s » non géré' % (uid, kind))
    _check_switch_ports(switches, vlans, bridges, {cfg.ports.get(u.split('.')[0]) for u in wans | {cfg.wan}})
    links = list(switches.values()) + vlans + bridges + vpn.wanted(udapi, warnings) + ipsec.wanted(udapi, warnings) \
        + openvpn.wanted(udapi, warnings)
    for link in links:
        if link['name'] in seen or link['name'] in cfg.ports.values():
            raise NetError('nom d\'interface en double : %s' % link['name'])
        seen.add(link['name'])
    return ifmap, links


def _check_switch_ports(switches, vlans, bridges, wan_devs):
    """A switch port belongs to its switch only: never the WAN, nor also a bridge member or a VLAN parent."""
    used = [x['parent'] for x in vlans] + [m for x in bridges for m in x['members']]
    ports = [m for x in switches.values() for m in x['members']]
    for m in ports:
        if m in wan_devs:
            raise NetError('%s: the WAN port cannot be a switch port' % m)
        if m in used or ports.count(m) > 1:
            raise NetError('%s: switch port also used elsewhere' % m)
    members = [m for x in bridges for m in x['members']]
    for x in switches.values():
        if x['name'] in members:
            raise NetError('%s: a switch cannot be a member of a bridge' % x['name'])


def wanted_routes(udapi, cfg, ifmap, warnings):
    out = []
    for r in udapi.get('routes/static') or []:
        if not r.get('enabled', True):
            continue
        dest = ipaddress.ip_network(r['destination'], strict=False)
        metric = str(int(r.get('distance', 1)))
        kind = r.get('type')
        fam = ['-6'] if dest.version == 6 else []  # IPv6 routes start with "-6" (see reconcile)
        if r.get('table') not in (None, 254, 'main'):  # e.g. the default route of a WAN's own table
            warnings.append('route %s: in table %s, not handled (left to the system)' % (dest, str(r['table'])[:12]))
        elif kind == 'unicast':  # recent format: a list of nexthops, each a gateway and/or an interface
            hops = r.get('nexthops') or []
            if len(hops) != 1:
                warnings.append('route %s: %d nexthops, only a single one is handled, route skipped' % (dest, len(hops)))
                continue
            try:
                gw = ipaddress.ip_address(hops[0]['gateway']) if hops[0].get('gateway') else None
                dev = ifmap(str(hops[0]['interface'])) if hops[0].get('interface') else None
            except KeyError:
                warnings.append('route %s: interface %s is not managed by tuxgate, route skipped'
                                % (dest, str(hops[0].get('interface'))[:20]))
                continue
            if gw is None and dev is None:
                warnings.append('route %s: nexthop without gateway or interface, route skipped' % dest)
            elif gw is not None and gw.version != dest.version:
                warnings.append('route %s: gateway %s is of the other IP family, route skipped' % (dest, gw))
            elif gw is not None and gw.is_link_local and dev is None:
                warnings.append('route %s: link-local gateway without interface, route skipped' % dest)
            else:
                out.append(fam + [str(dest)] + (['via', str(gw)] if gw else []) + (['dev', dev] if dev else [])
                           + ['metric', metric])
        elif kind == 'gateway' and r.get('gateway'):
            gw = ipaddress.ip_address(r['gateway'])
            if gw.version != dest.version:
                warnings.append('route %s: gateway %s is of the other IP family, route skipped' % (dest, gw))
            else:
                out.append(fam + [str(dest), 'via', str(gw), 'metric', metric])
        elif kind == 'blackhole':
            out.append(fam + ['blackhole', str(dest), 'metric', metric])
        elif kind == 'interface' and r.get('interface'):
            # the interface is a name (tunnels) or an object with an id
            uid = r['interface'].get('id') if isinstance(r['interface'], dict) else r['interface']
            try:
                out.append(fam + [str(dest), 'dev', ifmap(str(uid)), 'metric', metric])
            except KeyError:
                warnings.append('route %s: interface %s is not managed by tuxgate, route skipped'
                                % (dest, str(uid)[:20]))
        else:
            warnings.append('route %s : type « %s » non géré' % (dest, kind))
    return out


def _json(cmd):
    out = run(cmd).stdout.strip()
    return json.loads(out) if out else []


def live():
    """{interface: {mac, kind, master, v4, v6: [cidr] of global scope; all4, all6: [cidr] of any scope
    except "host" (link addresses included), for the firewall's ALL_* sets}"""
    res = {}
    for i in _json(['ip', '-d', '-j', 'addr', 'show']):
        if not i.get('ifname'):
            continue
        entry = {'mac': i.get('address'), 'master': i.get('master'),
                 'kind': (i.get('linkinfo') or {}).get('info_kind'), 'v4': [], 'v6': [], 'all4': [], 'all6': []}
        for a in i.get('addr_info') or []:
            if 'local' in a and a.get('scope') != 'host':
                cidr, fam = '%s/%d' % (a['local'], a['prefixlen']), 4 if a['family'] == 'inet' else 6
                entry['all%d' % fam].append(cidr)
                if a.get('scope') == 'global':
                    entry['v%d' % fam].append(cidr)
        res[i['ifname']] = entry
    return res


def _our_rules(check):
    """{(priority, mark, table): rule} of the "ip rule" entries in the priority range reserved for tuxgate."""
    res = run(['ip', '-j', '-4', 'rule', 'show'], check=check)
    try:
        rules = json.loads(res.stdout) if res.stdout.strip() else []
    except ValueError:
        rules = []
    out = {}
    for r in rules:
        p = r.get('priority')
        if isinstance(p, int) and pbr.PREF_FIRST <= p <= pbr.PREF_LAST:
            mark = int(str(r['fwmark']).split('/')[0], 16) if r.get('fwmark') else None
            out[(p, mark, str(r.get('table')))] = r
    return out


def _del_rule(key):
    pref, mark, table = key
    run(['ip', 'rule', 'del', 'pref', str(pref)] + (['fwmark', '0x%x' % mark] if mark is not None else []) +
        (['table', table] if table != 'None' else []), check=False)


def _policy(policy, state):
    """Routing tables and "ip rule" entries of policy routing. -> non-fatal failures."""
    tables, failed = (policy or {}).get('tables') or {}, []
    for t, info in sorted(tables.items()):
        table, hole = str(t), ['blackhole', 'default', 'metric', str(pbr.BLACKHOLE_METRIC), 'table', str(t),
                               'proto', ROUTE_PROTO]
        if info['strict']:  # blackhole first: never a window where the traffic would leave unencrypted
            run(['ip', 'route', 'replace'] + hole)
        else:
            run(['ip', 'route', 'del'] + hole, check=False)
        res = run(['ip', 'route', 'replace', 'default', 'dev', info['dev'], 'table', table, 'proto', ROUTE_PROTO],
                  check=False)
        if res.returncode:
            failed.append('table %s : %s' % (table, res.stderr.strip()))
    wanted = pbr.ip_rules(policy)
    have = _our_rules(check=True)
    for pref, mark, t in wanted:  # add before removing: routing is never interrupted
        if (pref, mark, str(t)) not in have:
            run(['ip', 'rule', 'add', 'pref', str(pref), 'fwmark', '0x%x' % mark, 'table', str(t)])
    keep = {(p, m, str(t)) for p, m, t in wanted}
    for key in [k for k in have if k not in keep]:
        _del_rule(key)
    for t in state.get('tables', []):
        if t not in tables:
            run(['ip', 'route', 'flush', 'table', str(t), 'proto', ROUTE_PROTO], check=False)
    state['tables'] = sorted(tables)
    return failed


def _sysctl(wanted, state):
    """Kernel settings (IPv6); the original values are saved for `restore`. -> non-fatal failures."""
    saved, failed = state.setdefault('sysctl', {}), []
    for key in [k for k in saved if k not in wanted]:  # no longer wanted: give the original value back
        run(['sysctl', '-qw', '%s=%s' % (key, saved.pop(key))], check=False)
    # the WAN's accept_ra before forwarding: otherwise enabling forwarding drops the advertisements the WAN gets
    for key, value in sorted(wanted.items(), key=lambda kv: ('accept_ra' not in kv[0], kv[0])):
        if key not in saved:
            cur = run(['sysctl', '-n', key], check=False)
            if cur.returncode == 0 and cur.stdout.strip():
                saved[key] = cur.stdout.strip()
        res = run(['sysctl', '-qw', '%s=%s' % (key, value)], check=False)
        if res.returncode:
            failed.append('%s : %s' % (key, res.stderr.strip()))
    return failed


def bridge_macs(link, links, now):
    """MAC addresses a bridge may carry, the preferred one first. A bridge on top of a switch must carry the
    switch's: the switch only passes up the frames sent to an address it knows."""
    switches = {x['name'] for x in links if x['kind'] == 'switch'}
    on_switch = {x['name'] for x in links if x['kind'] == 'vlan' and x['parent'] in switches}
    members = [m for m in link['members'] if m in on_switch] or link['members']
    return [now[m]['mac'] for m in members if m in now and now[m]['mac']]


def reconcile(links, routes, state, log, policy=None, sysctl=None):
    """Bring the system to the wanted state. `state` (persistent dict): created, original, tables, addrs6, sysctl."""
    now = live()
    created = state.setdefault('created', [])
    original = state.setdefault('original', {})
    names = [x['name'] for x in links]
    failed = []

    for link in links:  # refuse before touching anything
        name, kind = link['name'], 'bridge' if link['kind'] == 'switch' else link['kind']
        if name in now and name not in created and now[name]['kind'] != kind:
            raise NetError('%s already exists and is not a %s' % (name, kind))
        if link['kind'] in ('switch', 'tun') and name in now and name not in created:
            raise NetError('%s already exists and was not created by tuxgate' % name)
        needed = {'vlan': lambda: [link['parent']], 'switch': lambda: link['members'],
                  'bridge': lambda: link['members']}.get(link['kind'], list)()
        for dev in needed:
            if dev not in now and dev not in names:
                raise NetError('missing physical interface: %s' % dev)

    for name in [n for n in created if n not in names]:
        if name in now:
            log('suppression de %s' % name)
            run(['ip', 'link', 'del', name])
        created.remove(name)
        state.get('addrs6', {}).pop(name, None)

    for link in links:
        name = link['name']
        if name not in now:
            log('création de %s' % name)
            # given at creation, or udev may replace the generated address after we set ours
            macs = bridge_macs(link, links, live()) if link['kind'] in ('bridge', 'switch') else []
            address = ['address', macs[0]] if macs else []
            if link['kind'] == 'vlan':
                if link.get('wan'):  # the physical port carries nothing while it is down
                    run(['ip', 'link', 'set', link['parent'], 'up'])
                run(['ip', 'link', 'add', 'link', link['parent'], 'name', name, 'type', 'vlan', 'id', str(link['vid'])])
            elif link['kind'] == 'wireguard':
                run(['ip', 'link', 'add', name, 'type', 'wireguard'])
            elif link['kind'] == 'tun':  # persistent: routes and rules can use it while OpenVPN is away
                run(['ip', 'tuntap', 'add', 'dev', name, 'mode', 'tun'])
            elif link['kind'] == 'vti':
                run(['ip', 'link', 'add', name, 'type', 'vti', 'local', link['local'], 'remote', link['remote'],
                     'key', str(link['key'])])
            elif link['kind'] == 'switch':  # no default VLAN: a new port forwards nothing until set_vlans
                run(['ip', 'link', 'add', name] + address + ['type', 'bridge', 'stp_state', '0', 'forward_delay', '0',
                     'vlan_filtering', '1', 'vlan_default_pvid', '0'])
            else:
                run(['ip', 'link', 'add', name] + address + ['type', 'bridge', 'stp_state', '0', 'forward_delay', '0'])
            if name not in created:
                created.append(name)
        if link['kind'] == 'vti':  # a change of addresses or key needs no new interface
            if name in now:
                run(['ip', 'link', 'set', name, 'type', 'vti', 'local', link['local'], 'remote', link['remote'],
                     'key', str(link['key'])])
            run(['ip', 'link', 'set', name, 'mtu', str(link['mtu'])])
        if link['kind'] == 'wireguard':
            # syncconf only touches what changes: established tunnels are not cut
            res = run(['wg', 'syncconf', name, '/dev/stdin'], check=False, stdin=link['conf'])
            if res.returncode:
                msg = '%s : %s' % (name, (res.stderr or res.stdout).strip())
                if not link['client']:
                    raise NetError(msg)
                failed.append(msg)  # a client whose server does not resolve must not block everything
        if link['kind'] == 'switch' and name in now:  # before any port joins
            run(['ip', 'link', 'set', name, 'type', 'bridge', 'vlan_filtering', '1', 'vlan_default_pvid', '0'])
        if link['kind'] in ('bridge', 'switch'):
            have_now = live()
            macs = bridge_macs(link, links, have_now)
            if macs and have_now.get(name, {}).get('mac') not in macs:
                run(['ip', 'link', 'set', name, 'address', macs[0]])
            for m in link['members']:
                cur = live()
                if cur[m]['master'] != name:
                    if m not in created and m not in original:
                        original[m] = cur[m]['v4']
                    run(['ip', 'link', 'set', m, 'master', name])
                if cur[m]['v4']:  # les adresses passent au pont
                    run(['ip', '-4', 'addr', 'flush', 'dev', m, 'scope', 'global'])
                run(['ip', 'link', 'set', m, 'up'])
            for m, e in live().items():
                if e['master'] == name and m not in link['members'] and (m in created or m in original):
                    run(['ip', 'link', 'set', m, 'nomaster'])
        if link['kind'] == 'switch':
            switch.set_vlans(run, link)
        run(['ip', 'link', 'set', name, 'up'])
        have = live()[name]['v4']
        if link['kind'] == 'tun':  # OpenVPN sets the addresses of its own interface
            have = []
        for a in [a for a in have if a not in link['addrs']]:
            run(['ip', 'addr', 'del', a, 'dev', name])
        for a in link['addrs']:
            if a not in have:
                run(['ip', 'addr', 'add', a] + ([] if link['kind'] == 'wireguard' else ['brd', '+']) + ['dev', name])
        # IPv6: never remove an address that does not come from us (the system's prefix delegation
        # client may have put its own on the interface)
        mine, want6, have6 = state.setdefault('addrs6', {}), link.get('addrs6', []), live()[name].get('v6', [])
        for a in want6:
            if a not in have6:
                run(['ip', '-6', 'addr', 'add', a, 'dev', name])
        for a in [a for a in mine.get(name, []) if a not in want6]:
            run(['ip', '-6', 'addr', 'del', a, 'dev', name], check=False)
        if want6:
            mine[name] = list(want6)
        else:
            mine.pop(name, None)

    for fam, flag, host in ((4, '-4', '/32'), (6, '-6', '/128')):
        mine6 = [r[1:] for r in routes if r[0] == '-6']
        ours = mine6 if fam == 6 else [r for r in routes if r[0] != '-6']
        keep = {(r[1] if r[0] == 'blackhole' else r[0], r[-1]) for r in ours}
        for r in _json(['ip', '-j', flag, 'route', 'show', 'proto', ROUTE_PROTO]):
            dst = r['dst'] if '/' in r['dst'] else r['dst'] + host
            if dst in wan.HALVES + wan.HALVES6 and str(r.get('metric')) == wan.METRIC:  # WAN failover, handled by wan.py
                continue
            if (dst, str(r.get('metric', 0))) not in keep:
                run((['ip', flag, 'route', 'del'] + (['blackhole'] if r.get('type') == 'blackhole' else []) +
                     [dst, 'metric', str(r.get('metric', 0)), 'proto', ROUTE_PROTO]), check=False)
    for r in routes:
        res = run(['ip'] + (['-6'] if r[0] == '-6' else []) + ['route', 'replace'] + [x for x in r if x != '-6']
                  + ['proto', ROUTE_PROTO], check=False)
        if res.returncode:
            failed.append('route %s : %s' % (' '.join(r), res.stderr.strip()))
    failed += _policy(policy, state)
    failed += _sysctl(sysctl or {}, state)
    run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
    return failed


def teardown(state, log):
    """Supprime ce qui a été créé et rend leurs adresses aux interfaces d'origine."""
    run(['ip', 'route', 'flush', 'proto', ROUTE_PROTO], check=False)
    run(['ip', '-6', 'route', 'flush', 'proto', ROUTE_PROTO], check=False)
    for t in state.get('tables', []):
        run(['ip', 'route', 'flush', 'table', str(t), 'proto', ROUTE_PROTO], check=False)
    for key in _our_rules(check=False):
        _del_rule(key)
    state['tables'] = []
    for key, value in state.get('sysctl', {}).items():
        run(['sysctl', '-qw', '%s=%s' % (key, value)], check=False)
    state['sysctl'], state['addrs6'] = {}, {}
    now = live()
    for name in reversed(state.get('created', [])):
        if name in now:
            log('suppression de %s' % name)
            run(['ip', 'link', 'del', name], check=False)
    for dev, addrs in state.get('original', {}).items():
        for a in addrs:
            run(['ip', 'addr', 'replace', a, 'brd', '+', 'dev', dev], check=False)
    state['created'], state['original'] = [], {}
