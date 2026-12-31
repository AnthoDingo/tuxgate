"""Interfaces, VLAN, ponts et routes : état voulu, puis réconciliation avec iproute2.

Le WAN n'est jamais modifié : il reste géré par le système.
Seuls les objets créés par ce programme (mémorisés dans l'état) sont supprimés.
"""
import ipaddress
import json
import subprocess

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
        for i in interfaces:
            ident = i.get('identification') or {}
            uid, kind = str(ident.get('id')), ident.get('type')
            if uid in self.names:
                continue
            if kind == 'bridge':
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
    vlans, bridges, seen = [], [], set()
    for i in interfaces:
        ident = i.get('identification') or {}
        uid, kind = str(ident.get('id')), ident.get('type')
        enabled = (i.get('status') or {}).get('enabled', True)
        v4 = []
        for a in i.get('addresses') or []:
            if uid == 'lo':
                continue
            if a.get('version') != 'v4':
                warnings.append('%s : adresse IPv6 non gérée' % uid)
            elif a.get('type') == 'static':
                v4.append(str(ipaddress.ip_interface(a['cidr'])))
            elif uid != cfg.wan:
                warnings.append('%s : adressage « %s » non géré' % (uid, a.get('type')))
        if uid == cfg.wan or uid.startswith(cfg.wan + '.'):
            if v4 or kind != 'ethernet':
                warnings.append('%s : réglages WAN non appliqués, le WAN reste géré par le système' % uid)
            continue
        if kind == 'loopback' or not enabled:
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
            if parent not in cfg.ports:
                warnings.append('%s : port parent %s absent, ignoré' % (uid, parent))
                continue
            vlans.append({'name': ifmap(uid), 'kind': 'vlan', 'parent': ifmap(parent), 'vid': vid, 'addrs': v4})
        elif kind == 'bridge':
            members = []
            for m in (i.get('bridge') or {}).get('interfaces') or []:
                try:
                    members.append(ifmap(str(m['id'])))
                except KeyError:
                    warnings.append('%s : membre %s inconnu, ignoré' % (uid, m.get('id')))
            bridges.append({'name': ifmap(uid), 'kind': 'bridge', 'members': members, 'addrs': v4})
        else:
            warnings.append('%s : type d\'interface « %s » non géré' % (uid, kind))
    links = vlans + bridges
    for link in links:
        if link['name'] in seen or link['name'] in cfg.ports.values():
            raise NetError('nom d\'interface en double : %s' % link['name'])
        seen.add(link['name'])
    return ifmap, links


def wanted_routes(udapi, cfg, ifmap, warnings):
    out = []
    for r in udapi.get('routes/static') or []:
        if not r.get('enabled', True):
            continue
        dest = ipaddress.ip_network(r['destination'], strict=False)
        metric = str(int(r.get('distance', 1)))
        kind = r.get('type')
        if dest.version != 4:
            warnings.append('route %s : IPv6 non géré' % dest)
        elif kind == 'gateway' and r.get('gateway'):
            out.append([str(dest), 'via', str(ipaddress.ip_address(r['gateway'])), 'metric', metric])
        elif kind == 'blackhole':
            out.append(['blackhole', str(dest), 'metric', metric])
        elif kind == 'interface' and r.get('interface'):
            out.append([str(dest), 'dev', ifmap(str(r['interface'].get('id'))), 'metric', metric])
        else:
            warnings.append('route %s : type « %s » non géré' % (dest, kind))
    return out


def _json(cmd):
    out = run(cmd).stdout.strip()
    return json.loads(out) if out else []


def live():
    """{interface: {mac, kind, master, v4: [cidr], v6: [cidr]}}"""
    res = {}
    for i in _json(['ip', '-d', '-j', 'addr', 'show']):
        if not i.get('ifname'):
            continue
        entry = {'mac': i.get('address'), 'master': i.get('master'),
                 'kind': (i.get('linkinfo') or {}).get('info_kind'), 'v4': [], 'v6': []}
        for a in i.get('addr_info') or []:
            if 'local' in a and a.get('scope') == 'global':
                entry['v4' if a['family'] == 'inet' else 'v6'].append('%s/%d' % (a['local'], a['prefixlen']))
        res[i['ifname']] = entry
    return res


def reconcile(links, routes, state, log):
    """Amène le système à l'état voulu. `state` (dict persistant) : created, original."""
    now = live()
    created = state.setdefault('created', [])
    original = state.setdefault('original', {})
    names = [x['name'] for x in links]

    for link in links:  # refuser avant de toucher à quoi que ce soit
        if link['name'] in now and link['name'] not in created and now[link['name']]['kind'] != link['kind']:
            raise NetError('%s existe déjà et n\'est pas de type %s' % (link['name'], link['kind']))
        needed = [link['parent']] if link['kind'] == 'vlan' else [m for m in link['members'] if m not in names]
        for dev in needed:
            if dev not in now:
                raise NetError('interface physique absente : %s' % dev)

    for name in [n for n in created if n not in names]:
        if name in now:
            log('suppression de %s' % name)
            run(['ip', 'link', 'del', name])
        created.remove(name)

    for link in links:
        name = link['name']
        if name not in now:
            log('création de %s' % name)
            if link['kind'] == 'vlan':
                run(['ip', 'link', 'add', 'link', link['parent'], 'name', name, 'type', 'vlan', 'id', str(link['vid'])])
            else:
                run(['ip', 'link', 'add', name, 'type', 'bridge', 'stp_state', '0', 'forward_delay', '0'])
            if name not in created:
                created.append(name)
        if link['kind'] == 'bridge':
            for m in link['members']:
                cur = live()
                if cur[m]['master'] != name:
                    if m not in created and m not in original:
                        original[m] = cur[m]['v4']
                    if cur[m]['mac']:
                        run(['ip', 'link', 'set', name, 'address', cur[m]['mac']])
                    run(['ip', 'link', 'set', m, 'master', name])
                if cur[m]['v4']:  # les adresses passent au pont
                    run(['ip', '-4', 'addr', 'flush', 'dev', m, 'scope', 'global'])
                run(['ip', 'link', 'set', m, 'up'])
            for m, e in live().items():
                if e['master'] == name and m not in link['members'] and (m in created or m in original):
                    run(['ip', 'link', 'set', m, 'nomaster'])
        run(['ip', 'link', 'set', name, 'up'])
        have = live()[name]['v4']
        for a in [a for a in have if a not in link['addrs']]:
            run(['ip', 'addr', 'del', a, 'dev', name])
        for a in link['addrs']:
            if a not in have:
                run(['ip', 'addr', 'add', a, 'brd', '+', 'dev', name])

    keep = {(r[1] if r[0] == 'blackhole' else r[0], r[-1]) for r in routes}
    for r in _json(['ip', '-j', '-4', 'route', 'show', 'proto', ROUTE_PROTO]):
        dst = r['dst'] if '/' in r['dst'] else r['dst'] + '/32'
        if (dst, str(r.get('metric', 0))) not in keep:
            run((['ip', 'route', 'del'] + (['blackhole'] if r.get('type') == 'blackhole' else []) +
                 [dst, 'metric', str(r.get('metric', 0)), 'proto', ROUTE_PROTO]), check=False)
    failed = []
    for r in routes:
        res = run(['ip', 'route', 'replace'] + r + ['proto', ROUTE_PROTO], check=False)
        if res.returncode:
            failed.append('route %s : %s' % (' '.join(r), res.stderr.strip()))
    run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
    return failed


def teardown(state, log):
    """Supprime ce qui a été créé et rend leurs adresses aux interfaces d'origine."""
    run(['ip', 'route', 'flush', 'proto', ROUTE_PROTO], check=False)
    now = live()
    for name in reversed(state.get('created', [])):
        if name in now:
            log('suppression de %s' % name)
            run(['ip', 'link', 'del', name], check=False)
    for dev, addrs in state.get('original', {}).items():
        for a in addrs:
            run(['ip', 'addr', 'replace', a, 'brd', '+', 'dev', dev], check=False)
    state['created'], state['original'] = [], {}
