"""Interfaces, VLAN, ponts et routes : état voulu, puis réconciliation avec iproute2.

Le WAN n'est jamais modifié : il reste géré par le système.
Seuls les objets créés par ce programme (mémorisés dans l'état) sont supprimés.
"""
import ipaddress
import json
import subprocess

from . import pbr, vpn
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
    for name in vpn.names(udapi):
        ifmap.names.setdefault(name, name)
    vlans, bridges, seen = [], [], set()
    for i in interfaces:
        ident = i.get('identification') or {}
        uid, kind = str(ident.get('id')), ident.get('type')
        enabled = (i.get('status') or {}).get('enabled', True)
        v4, v6 = [], []
        is_wan = uid == cfg.wan or uid.startswith(cfg.wan + '.')
        for a in i.get('addresses') or []:
            if uid == 'lo':
                continue
            if a.get('version') != 'v4':
                ip6 = ipaddress.ip_interface(a['cidr']) if a.get('type') == 'static' and a.get('cidr') else None
                if ip6 is not None and not is_wan and ip6.version == 6 and not ip6.ip.is_link_local:
                    v6.append(str(ip6))  # le préfixe est annoncé, les adresses des autres ne sont jamais retirées
                else:
                    warnings.append('%s : adresse IPv6 non gérée' % uid)
            elif a.get('type') == 'static':
                v4.append(str(ipaddress.ip_interface(a['cidr'])))
            elif uid != cfg.wan:
                warnings.append('%s : adressage « %s » non géré' % (uid, a.get('type')))
        if is_wan:
            if v4 or kind != 'ethernet':
                warnings.append('%s : réglages WAN non appliqués, le WAN reste géré par le système' % uid)
            continue
        if kind == 'loopback' or not enabled:
            continue
        if (i.get('ipv6') or {}).get('dhcp6PDUseFromInterface'):
            warnings.append('%s : délégation de préfixe IPv6 : le système doit fournir le préfixe (client '
                            'DHCPv6-PD sur le WAN), tuxgate annonce le /64 présent sur l\'interface' % uid)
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
        else:
            warnings.append('%s : type d\'interface « %s » non géré' % (uid, kind))
    links = vlans + bridges + vpn.wanted(udapi, warnings)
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
    """{interface: {mac, kind, master, v4, v6: [cidr] de portée globale ; all4, all6: [cidr] de toute portée
    sauf « host » (adresses de lien comprises), pour les listes ALL_* du pare-feu}"""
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
    """{(priorité, marque, table): règle} des règles « ip rule » de la plage de priorités réservée à tuxgate."""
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
    """Tables de routage et règles « ip rule » du routage par politique. -> échecs non fatals."""
    tables, failed = (policy or {}).get('tables') or {}, []
    for t, info in sorted(tables.items()):
        table, hole = str(t), ['blackhole', 'default', 'metric', str(pbr.BLACKHOLE_METRIC), 'table', str(t),
                               'proto', ROUTE_PROTO]
        if info['strict']:  # trou noir d'abord : jamais de fenêtre où le trafic sortirait en clair
            run(['ip', 'route', 'replace'] + hole)
        else:
            run(['ip', 'route', 'del'] + hole, check=False)
        res = run(['ip', 'route', 'replace', 'default', 'dev', info['dev'], 'table', table, 'proto', ROUTE_PROTO],
                  check=False)
        if res.returncode:
            failed.append('table %s : %s' % (table, res.stderr.strip()))
    wanted = pbr.ip_rules(policy)
    have = _our_rules(check=True)
    for pref, mark, t in wanted:  # ajouter avant de retirer : le routage n'est jamais interrompu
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
    """Réglages du noyau (IPv6) ; les valeurs d'origine sont mémorisées pour `restore`. -> échecs non fatals."""
    saved, failed = state.setdefault('sysctl', {}), []
    for key in [k for k in saved if k not in wanted]:  # plus voulu : on rend la valeur d'origine
        run(['sysctl', '-qw', '%s=%s' % (key, saved.pop(key))], check=False)
    # accept_ra du WAN avant le routage : sinon l'activation du routage coupe les annonces reçues par le WAN
    for key, value in sorted(wanted.items(), key=lambda kv: ('accept_ra' not in kv[0], kv[0])):
        if key not in saved:
            cur = run(['sysctl', '-n', key], check=False)
            if cur.returncode == 0 and cur.stdout.strip():
                saved[key] = cur.stdout.strip()
        res = run(['sysctl', '-qw', '%s=%s' % (key, value)], check=False)
        if res.returncode:
            failed.append('%s : %s' % (key, res.stderr.strip()))
    return failed


def reconcile(links, routes, state, log, policy=None, sysctl=None):
    """Amène le système à l'état voulu. `state` (dict persistant) : created, original, tables, addrs6, sysctl."""
    now = live()
    created = state.setdefault('created', [])
    original = state.setdefault('original', {})
    names = [x['name'] for x in links]
    failed = []

    for link in links:  # refuser avant de toucher à quoi que ce soit
        if link['name'] in now and link['name'] not in created and now[link['name']]['kind'] != link['kind']:
            raise NetError('%s existe déjà et n\'est pas de type %s' % (link['name'], link['kind']))
        needed = {'vlan': lambda: [link['parent']],
                  'bridge': lambda: [m for m in link['members'] if m not in names]}.get(link['kind'], list)()
        for dev in needed:
            if dev not in now:
                raise NetError('interface physique absente : %s' % dev)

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
            if link['kind'] == 'vlan':
                run(['ip', 'link', 'add', 'link', link['parent'], 'name', name, 'type', 'vlan', 'id', str(link['vid'])])
            elif link['kind'] == 'wireguard':
                run(['ip', 'link', 'add', name, 'type', 'wireguard'])
            else:
                run(['ip', 'link', 'add', name, 'type', 'bridge', 'stp_state', '0', 'forward_delay', '0'])
            if name not in created:
                created.append(name)
        if link['kind'] == 'wireguard':
            # syncconf ne touche que ce qui change : les tunnels établis ne sont pas coupés
            res = run(['wg', 'syncconf', name, '/dev/stdin'], check=False, stdin=link['conf'])
            if res.returncode:
                msg = '%s : %s' % (name, (res.stderr or res.stdout).strip())
                if not link['client']:
                    raise NetError(msg)
                failed.append(msg)  # un client dont le serveur ne se résout pas ne doit pas tout bloquer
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
                run(['ip', 'addr', 'add', a] + ([] if link['kind'] == 'wireguard' else ['brd', '+']) + ['dev', name])
        # IPv6 : jamais d'adresse retirée qui ne vienne pas de nous (un client de délégation de préfixe
        # du système peut avoir mis la sienne sur l'interface)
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

    keep = {(r[1] if r[0] == 'blackhole' else r[0], r[-1]) for r in routes}
    for r in _json(['ip', '-j', '-4', 'route', 'show', 'proto', ROUTE_PROTO]):
        dst = r['dst'] if '/' in r['dst'] else r['dst'] + '/32'
        if (dst, str(r.get('metric', 0))) not in keep:
            run((['ip', 'route', 'del'] + (['blackhole'] if r.get('type') == 'blackhole' else []) +
                 [dst, 'metric', str(r.get('metric', 0)), 'proto', ROUTE_PROTO]), check=False)
    for r in routes:
        res = run(['ip', 'route', 'replace'] + r + ['proto', ROUTE_PROTO], check=False)
        if res.returncode:
            failed.append('route %s : %s' % (' '.join(r), res.stderr.strip()))
    failed += _policy(policy, state)
    failed += _sysctl(sysctl or {}, state)
    run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
    return failed


def teardown(state, log):
    """Supprime ce qui a été créé et rend leurs adresses aux interfaces d'origine."""
    run(['ip', 'route', 'flush', 'proto', ROUTE_PROTO], check=False)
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
