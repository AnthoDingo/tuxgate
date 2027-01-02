"""Routage par politique : firewall/pbr + routes/tables -> marquage nftables, règles ip et tables de routage.

Même principe qu'UniFi : le pare-feu marque les paquets, une règle « ip rule » envoie les paquets marqués vers
une table de routage dont la route par défaut sort par le VPN. En mode strict, une route « trou noir » de
secours bloque le trafic si le VPN tombe, au lieu de le laisser sortir en clair par le WAN.

Principe de sûreté : une règle qu'on ne sait pas traduire fait refuser la configuration, car elle laisserait
passer par le WAN un trafic prévu pour un tunnel.
"""
import re

from .firewall import Refused

MARK_BASE = 0x7e000000  # marque = MARK_BASE | numéro de table (le champ entier est écrit)
PREF_FIRST, PREF_LAST = 11000, 11999  # priorités « ip rule » réservées à tuxgate, avant « main » (32766)
BLACKHOLE_METRIC = 4000
RESERVED_TABLES = {0, 253, 254, 255}
VPN_NAME = re.compile(r'(wg|vti|tlprt|vtun|tun|tap)')  # interfaces de tunnel qu'on ne doit jamais contourner


def _dev(value):
    return str(value.get('id') if isinstance(value, dict) else value)


def wanted(udapi, cfg, links, warnings):
    """-> {'rules': [{'rule', 'table', 'mark'}], 'tables': {numéro: {'dev', 'strict'}}}"""
    tables = {int(t['id']): _dev(t.get('interface')) for t in udapi.get('routes/tables') or []}
    active = {x['name'] for x in links if x['kind'] in ('wireguard', 'tun')}
    out = {'rules': [], 'tables': {}}
    for r in (udapi.get('firewall/pbr') or {}).get('rules') or []:
        if not r.get('enabled', True):
            continue
        label = str(r.get('description') or r.get('id'))[:60]
        mode = r.get('routingMode') or {}
        if mode.get('mode') != 'table':
            raise Refused('routage par politique « %s » : mode « %s » non géré' % (label, str(mode.get('mode'))[:30]))
        table = int(mode['pbrTable'])
        if not 1 <= table <= 65535 or table in RESERVED_TABLES:
            raise Refused('routage par politique « %s » : table %d invalide' % (label, table))
        if table not in tables:
            raise Refused('routage par politique « %s » : table %d inconnue' % (label, table))
        version = r.get('ipVersion')
        if version == 'v6only':
            warnings.append('routage par politique « %s » : IPv6 non géré, règle omise' % label)
            continue
        if version == 'both':
            warnings.append('routage par politique « %s » : partie IPv6 non gérée' % label)
        dev = tables[table]
        if dev in active:
            entry = out['tables'].setdefault(table, {'dev': dev, 'strict': False})
            entry['strict'] = entry['strict'] or bool(mode.get('strict'))
            rule = {k: v for k, v in r.items() if k != 'routingMode'}
            out['rules'].append({'rule': rule, 'table': table, 'mark': MARK_BASE | table})
        elif VPN_NAME.match(dev):
            raise Refused('routage par politique « %s » : l\'interface VPN %s est désactivée ou non gérée, '
                          'le trafic sortirait en clair' % (label, dev[:20]))
        else:  # sortie par un WAN : le système route déjà par le WAN
            warnings.append('routage par politique « %s » : sortie par %s laissée au système (un seul WAN)'
                            % (label, dev[:20]))
    used = {t['dev'] for t in out['tables'].values()}
    for x in links:
        if x['kind'] == 'wireguard' and x['client'] and x['name'] not in used \
                and any(n.prefixlen == 0 for n in x['allowed']):
            warnings.append('%s : AllowedIPs 0.0.0.0/0 mais aucune règle de routage par politique ne l\'utilise, '
                            'aucun trafic n\'y passe' % x['name'])
        if x['kind'] == 'tun' and x['client'] and x['name'] not in used:
            warnings.append('%s: no policy route uses this OpenVPN client, no traffic goes through it' % x['name'])
    return out


def ip_rules(policy):
    """[(priorité, marque, table)] : une règle « ip rule » par table."""
    return [(PREF_FIRST + i, MARK_BASE | t, t) for i, t in enumerate(sorted((policy or {}).get('tables') or {}))]
