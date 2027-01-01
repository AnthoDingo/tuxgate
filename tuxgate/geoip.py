"""Country filtering (services/geoipFiltering), as nftables sets.

Follows what a UniFi gateway applies: before any user rule, new connections from (in) or to (out) the listed
countries are dropped on the WAN interfaces, on input and forward. Private and link-local ranges are exempt.

The country database is a CSV of "first address,last address,country code" lines (IPv4 and IPv6, optionally
gzipped), such as DB-IP's free "IP to Country Lite". It is not shipped: without it the configuration is refused.
"""
import gzip
import ipaddress
import re

KEYS = {'enabled', 'action', 'countryList', 'direction', 'interfaces'}
EXEMPT = {4: '0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, '
             '224.0.0.0/4, 255.255.255.255',
          6: '::1, fc00::/7, fe80::/10, ff00::/8'}


def wanted(udapi, ifmap):
    """-> {'devs': [...], 'countries': [...]} or None. Only the observed form is accepted (block, both ways)."""
    conf = (udapi.get('services') or {}).get('geoipFiltering') or {}
    if not conf.get('enabled'):
        return None
    unknown = sorted(set(conf) - KEYS)
    if unknown:
        raise ValueError('country filtering: unknown settings: %s' % ', '.join(unknown))
    if conf.get('action') != 'block' or conf.get('direction') != 'both':
        raise ValueError('country filtering: only "block" in both directions is handled, not %r, %r'
                         % (conf.get('action'), conf.get('direction')))
    countries = conf.get('countryList') or []
    if not all(isinstance(c, str) and re.fullmatch('[A-Z]{2}', c) for c in countries):
        raise ValueError('country filtering: invalid country list')
    devs = []
    for i in conf.get('interfaces') or []:
        try:
            devs.append(ifmap(str(i.get('id'))))
        except KeyError:
            raise ValueError('country filtering: unknown interface %r' % i.get('id'))
    if not devs:
        raise ValueError('country filtering: no interface')
    return {'devs': sorted(set(devs)), 'countries': sorted(set(countries))} if countries else None


def load(path, countries):
    """-> {4: [nft elements], 6: [...]} of the countries; each of them must be in the database."""
    out, found = {4: [], 6: []}, set()
    try:
        with open(path, 'rb') as f:
            opener = gzip.open if f.read(2) == b'\x1f\x8b' else open
        with opener(path, 'rt', encoding='utf-8') as f:
            for line in f:
                row = [x.strip().strip('"') for x in line.split(',')]
                if len(row) < 3 or row[2] not in countries:
                    continue
                first, last = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
                if first.version != last.version or first > last:
                    raise ValueError('country database %s: bad range %s-%s' % (path, first, last))
                out[first.version].append(str(first) if first == last else '%s-%s' % (first, last))
                found.add(row[2])
    except (OSError, EOFError) as e:
        raise ValueError('country filtering is enabled but the database cannot be read (see README): %s' % e)
    missing = sorted(set(countries) - found)
    if missing:
        raise ValueError('country database %s has no address for: %s' % (path, ', '.join(missing)))
    return out


def render(table, devs, always_allow):
    """nftables sets and chains; `table`: {4: [elements], 6: [...]}."""
    out = []
    for fam, typ in ((4, 'ipv4_addr'), (6, 'ipv6_addr')):
        elements = ' elements = { %s }' % ', '.join(table[fam]) if table[fam] else ''
        out.append('  set geoip%d { type %s; flags interval; auto-merge;%s }' % (fam, typ, elements))
    for chain, side in (('geoip_in', 'saddr'), ('geoip_out', 'daddr')):
        out.append('  chain %s {' % chain)
        for fam, word in ((4, 'ip'), (6, 'ip6')):
            out.append('    %s %s { %s } return' % (word, side, EXEMPT[fam]))
        for fam, word in ((4, 'ip'), (6, 'ip6')):
            out.append('    %s %s @geoip%d counter drop comment "country filtering"' % (word, side, fam))
        out.append('  }')
    match = '{ %s }' % ', '.join('"%s"' % d for d in devs)
    safety = ['    %s saddr %s accept comment "safety always_allow"' % ('ip' if n.version == 4 else 'ip6', n)
              for n in always_allow]
    # "accept" here only ends this chain: the UniFi rules of the other chains still apply
    for hook, lines in (('input', safety + ['    iifname %s jump geoip_in' % match]),
                        ('forward', ['    iifname %s jump geoip_in' % match,
                                     '    oifname %s jump geoip_out' % match])):
        out += ['  chain geoip_%s {' % hook,
                '    type filter hook %s priority filter - 1; policy accept;' % hook,
                '    ct state { established, related } accept'] + lines + ['  }']
    return out
