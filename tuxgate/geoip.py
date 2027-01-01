"""Country filtering (services/geoipFiltering), as nftables sets.

Follows what a UniFi gateway applies, before any user rule, to new connections on the WAN interfaces: "block" drops
those from (incoming) or to (outgoing) the listed countries, "allow" drops those from or to every other address;
"both" does both. Private and link-local ranges are exempt.

The country database is a CSV of "first address,last address,country code" lines (IPv4 and IPv6, optionally
gzipped). It is not shipped: DB-IP's free "IP to Country Lite" is downloaded when filtering is first enabled, then
refreshed monthly. A file put there by hand, or set with [geoip] database, is never replaced. Without a database
the configuration is refused.
"""
import datetime
import gzip
import http.client
import ipaddress
import os
import re
import tempfile
import urllib.request

KEYS = {'enabled', 'action', 'countryList', 'direction', 'interfaces'}
EXEMPT = {4: '0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, '
             '224.0.0.0/4, 255.255.255.255',
          6: '::1, fc00::/7, fe80::/10, ff00::/8'}
URL = 'https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz'
MAX_SIZE = 64 * 1024 * 1024  # compressed; the real file is a few megabytes
MARK = '.month'  # next to a database we downloaded: its month. Without it the file is the user's


class Unavailable(ValueError):
    """The database could not be downloaded: worth retrying later."""


def _months(today):
    """This month, and the previous one for the days before the new file is published."""
    return [d.strftime('%Y-%m') for d in (today, today.replace(day=1) - datetime.timedelta(days=1))]


def update(path, countries, today=None):
    """Download the current database to `path`, checked before it replaces the old one. -> True if it changed."""
    if os.path.exists(path) and not os.path.exists(path + MARK):
        return False
    try:
        with open(path + MARK) as f:
            have = f.read().strip() if os.path.exists(path) else ''
    except FileNotFoundError:
        have = ''
    error = None
    for month in _months(today or datetime.date.today()):
        if month == have:
            return False
        try:
            with urllib.request.urlopen(URL % month, timeout=30) as r:
                data = r.read(MAX_SIZE + 1)
        except (OSError, http.client.HTTPException) as e:
            error = e
            continue
        if len(data) > MAX_SIZE:
            raise Unavailable('country database download: file too large')
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            try:
                load(tmp, countries)  # complete, readable, and it knows every blocked country
            except ValueError as e:
                raise Unavailable('country database %s is not usable: %s' % (month, e))
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        with open(path + MARK, 'w') as f:
            f.write(month)
        return True
    raise Unavailable('country database download failed: %s' % error)


def wanted(udapi, ifmap):
    """-> {'devs': [...], 'countries': [...], 'action': ..., 'direction': ...} or None. Anything else is refused."""
    conf = (udapi.get('services') or {}).get('geoipFiltering') or {}
    if not conf.get('enabled'):
        return None
    unknown = sorted(set(conf) - KEYS)
    if unknown:
        raise ValueError('country filtering: unknown settings: %s' % ', '.join(unknown))
    action, direction = conf.get('action'), conf.get('direction')
    if action not in ('block', 'allow') or direction not in ('both', 'incoming', 'outgoing'):
        raise ValueError('country filtering: unknown action or direction: %r, %r' % (action, direction))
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
    if not countries:
        if action == 'allow':  # "only these countries" with none listed: not something to guess
            raise ValueError('country filtering: no country is allowed')
        return None
    return {'devs': sorted(set(devs)), 'countries': sorted(set(countries)), 'action': action, 'direction': direction}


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


def render(table, devs, always_allow, action='block', direction='both'):
    """nftables sets and chains; `table`: {4: [elements], 6: [...]}."""
    out = []
    for fam, typ in ((4, 'ipv4_addr'), (6, 'ipv6_addr')):
        elements = ' elements = { %s }' % ', '.join(table[fam]) if table[fam] else ''
        out.append('  set geoip%d { type %s; flags interval; auto-merge;%s }' % (fam, typ, elements))
    for chain, side in (('geoip_in', 'saddr'), ('geoip_out', 'daddr')):
        out.append('  chain %s {' % chain)
        for fam, word in ((4, 'ip'), (6, 'ip6')):
            out.append('    %s %s { %s } return' % (word, side, EXEMPT[fam]))
        if action == 'allow':  # what is listed leaves the chain, the rest is dropped
            for fam, word in ((4, 'ip'), (6, 'ip6')):
                out.append('    %s %s @geoip%d return' % (word, side, fam))
            out.append('    counter drop comment "country filtering"')
        else:
            for fam, word in ((4, 'ip'), (6, 'ip6')):
                out.append('    %s %s @geoip%d counter drop comment "country filtering"' % (word, side, fam))
        out.append('  }')
    match = '{ %s }' % ', '.join('"%s"' % d for d in devs)
    safety = ['    %s saddr %s accept comment "safety always_allow"' % ('ip' if n.version == 4 else 'ip6', n)
              for n in always_allow]
    # "accept" here only ends this chain: the UniFi rules of the other chains still apply
    incoming = ['    iifname %s jump geoip_in' % match] if direction != 'outgoing' else []
    outgoing = ['    oifname %s jump geoip_out' % match] if direction != 'incoming' else []
    for hook, lines in (('input', safety + incoming), ('forward', incoming + outgoing)):
        out += ['  chain geoip_%s {' % hook,
                '    type filter hook %s priority filter - 1; policy accept;' % hook,
                '    ct state { established, related } accept'] + lines + ['  }']
    return out
