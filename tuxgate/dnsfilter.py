"""Domain blocking (services/utm "dnsResolvRules"), as a second dnsmasq in front of the main one.

As on a UniFi gateway, the DNS queries (port 53, whatever the server) of the filtered clients are redirected to a
filtering resolver. It answers nothing for the blocked domains and passes the rest to the main dnsmasq, so local
names keep working. One instance per rule, on its own port.

UniFi's content categories come from Ubiquiti's cloud and cannot be reproduced. "FAMILY" is approximated: the
instance passes the queries to Cloudflare's family resolver (malware and adult content), except the local and
explicitly allowed names, which still go to the main dnsmasq. A few other categories are blocked with public domain
lists (categories.py). Safe Search answers the search engines' own names with their restricted addresses
(safesearch.py). The rest is refused, like any filtering rule tuxgate cannot enforce.
"""
import ipaddress
import os
import re

from . import categories, dns, firewall, geoip, net, safesearch

PORT = 1053
SERVICE = 'tuxgate-dnsfilter@%d.service'
# Version of "services/utm" declared to the controller: 5 is the first that gets the "dnsResolvRules" read here (1 to 4
# get an older "dnsFilter" format); 6 adds a block page with a certificate and its key, which is not served.
UTM_VERSION = 5
RULE_KEYS = {'sourceCIDRs', 'sourceMACs', 'sourceInterfaces', 'blockConditions', 'safeMode'}
CONDITION_KEYS = {'includedDomains', 'excludedDomains', 'categories', 'logging'}
DOMAIN = re.compile(r'[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*')
MAC = re.compile(r'(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}')
FAMILY_RESOLVERS = ['1.1.1.3', '1.0.0.3']  # https://developers.cloudflare.com/1.1.1.1/ip-addresses/


def _domain(value):
    text = str(value).lower()
    text = text[2:] if text.startswith('*.') else text
    text = text[:-1] if text.endswith('.') else text
    if len(text) > 253 or not DOMAIN.fullmatch(text):
        raise ValueError('invalid domain %r' % str(value)[:60])
    return text


def _under(name, domains):
    """Is name one of the `domains` (a set: category lists are large) or below one?"""
    labels = name.split('.')
    return any('.'.join(labels[i:]) in domains for i in range(len(labels)))


def _upstreams(udapi, ifmap, links):
    """The main dnsmasq when it serves DNS (local and DHCP names), else the system's servers."""
    fwd = (udapi.get('services') or {}).get('dnsForwarder') or {}
    if fwd.get('enabled'):
        listening = {ifmap(str(i['id'])) for i in fwd.get('listenInterfaces') or []}
        for link in links:
            if link['name'] in listening:
                for cidr in link.get('addrs') or []:
                    return [str(ipaddress.ip_interface(cidr).ip)]
    servers = (udapi.get('system') or {}).get('dnsServers') or []
    return [str(ipaddress.ip_address(d['address'])) for d in servers if d.get('address')]


def _local_names(udapi, ifmap):
    """Names and domains only the main dnsmasq knows, read from the configuration it is given."""
    names = set()
    for line in (dns.render(udapi, ifmap, '', [], ipv6=False) or '').splitlines():
        key, _, value = line.partition('=')
        if key == 'host-record':
            names.update(value.split(',')[:-1])
        elif key == 'address':
            names.add(value.split('/')[1])
        elif key == 'interface-name':
            names.add(value.split(',')[0])
        elif key == 'dhcp-option' and ',option:domain-name,' in value:
            names.add(value.rsplit(',', 1)[1])
    return {n.lower() for n in names}


def _safe_search(rule, directory):
    """-> {name: [addresses]} of the search engines whose Safe Search the rule turns on."""
    mode = rule.get('safeMode') or {}
    if not isinstance(mode, dict) or set(mode) - set(safesearch.TARGETS) \
            or not all(isinstance(v, bool) for v in mode.values()) or (any(mode.values()) and not directory):
        raise ValueError('Safe Search settings that cannot be enforced here')
    forced = {}
    for engine in sorted(k for k, on in mode.items() if on):
        hosts, addresses = safesearch.load(directory, engine)
        for host in hosts:
            forced[_domain(host)] = [str(ipaddress.ip_address(a)) for a in addresses]
    return forced


def _rule(rule, ifmap, local, directory):
    """-> (sources [(nft match, devices)], blocked domains, exempted domains, family filter, listed categories,
    Safe Search names) or None if nothing is filtered."""
    if 'schedule' in rule:
        raise ValueError('a content filtering schedule is not supported: set it to "Always" in UniFi')
    if set(rule) - RULE_KEYS:
        raise ValueError('unknown settings: %s' % ', '.join(sorted(set(rule) - RULE_KEYS)))
    blocked, exempted, family, listed = set(), set(), False, set()
    conditions = rule.get('blockConditions') or []
    if len(conditions) > 1:
        raise ValueError('several block conditions in one rule')
    for c in conditions:
        if set(c) - CONDITION_KEYS:
            raise ValueError('unknown settings: %s' % ', '.join(sorted(set(c) - CONDITION_KEYS)))
        chosen = {str(x) for x in c.get('categories') or []}
        unknown = sorted(chosen - {'FAMILY'} - set(categories.URLS if directory else ()))
        if unknown:
            raise ValueError('content categories (%s) cannot be enforced here: remove them in UniFi, only FAMILY, %s '
                             'and blocked domains are supported'
                             % (', '.join(x[:20] for x in unknown), ', '.join(sorted(categories.URLS))))
        family = family or 'FAMILY' in chosen
        listed |= chosen - {'FAMILY'}
        blocked |= {_domain(d) for d in c.get('includedDomains') or []}
        exempted |= {_domain(d) for d in c.get('excludedDomains') or []}
    for name in sorted(listed):
        blocked |= categories.load(directory, name)
    forced = _safe_search(rule, directory)
    if not blocked and not family and not forced:
        return None
    sources = []
    devs = [ifmap(str(i)) for i in rule.get('sourceInterfaces') or []]
    if not set(devs) <= set(local):
        raise ValueError('the source interfaces must be local networks')
    if devs:
        sources.append(('', devs))
    nets = [ipaddress.ip_network(str(n), strict=False) for n in rule.get('sourceCIDRs') or []]
    sources += [('%s saddr %s' % ('ip' if n.version == 4 else 'ip6', n), local) for n in nets]
    for mac in rule.get('sourceMACs') or []:
        if not MAC.fullmatch(str(mac)):
            raise ValueError('invalid MAC address %r' % str(mac)[:20])
        sources.append(('ether saddr ' + str(mac).lower(), local))
    if not sources:
        raise ValueError('a rule without any source')
    return sources, blocked, exempted, family, sorted(listed), forced


def _config(port, devs, upstreams, blocked, exempted, family=None, forced=None):
    """family: None, or (local names, local IPv4 subnets) that the family resolver must not be asked about."""
    out = ['# Generated by tuxgate: do not edit', 'port=%d' % port, 'bind-dynamic', 'except-interface=lo']
    out += ['interface=%s' % d for d in devs] + ['no-resolv', 'no-hosts']
    out += ['server=%s' % u for u in (FAMILY_RESOLVERS if family else upstreams)]
    # an exempted name inside a blocked domain: the most specific entry wins
    blocked = sorted(d for d in blocked if not _under(d, exempted))
    if family:  # local and allowed names skip the family resolver; '//' is the names without a domain
        names, subnets = family
        forwarded = sorted(exempted | {n for n in names if not _under(n, blocked)}) + ['']
        out += ['bogus-priv'] + ['rev-server=%s,%s' % (s, u) for s in subnets for u in upstreams]
    else:
        forwarded = sorted(e for e in exempted if _under(e, blocked))
    forced = {h: a for h, a in (forced or {}).items() if not _under(h, set(blocked))}  # blocked wins
    for name in forwarded:
        if not (name and _under(name, forced)):  # an allowed search engine keeps its Safe Search
            out += ['server=/%s/%s' % (name, u) for u in upstreams]
    for name in sorted(forced):  # like a blocked name, never forwarded, but with the restricted addresses
        out += ['local=/%s/' % name] + ['address=/%s/%s' % (name, a) for a in forced[name]]
    for name in blocked:  # 0.0.0.0 and :: for addresses, no data for the other types, never forwarded
        out += ['local=/%s/' % name, 'address=/%s/#' % name]
    return '\n'.join(out) + '\n'


def declare(payload):
    """Tell the controller this gateway filters content: without "services/utm" it sends no rule, and says nothing."""
    detail = (payload.get('udapi_version') or {}).get('versionDetail')
    if detail is not None:
        detail['services/utm'] = UTM_VERSION


def wanted(udapi, ifmap, links, warnings, directory=None):
    """-> [{'port', 'matches': [nft], 'devs': [...], 'conf'}]. Raises firewall.Refused: never silently unfiltered."""
    utm = (udapi.get('services') or {}).get('utm') or {}
    if not utm.get('enabled') or not utm.get('dnsResolvRules'):
        return []
    local = sorted(x['name'] for x in links if x['kind'] == 'bridge' and x['addrs'])
    try:
        rules = [r for r in (_rule(r, ifmap, local, directory) for r in utm['dnsResolvRules']) if r]
        if len(rules) > 1:
            seen = set()
            for sources, *_ in rules:
                if any(match for match, _ in sources) or seen & set(sources[0][1]):
                    raise ValueError('several rules whose clients may overlap')
                seen |= set(sources[0][1])
        upstreams = _upstreams(udapi, ifmap, links) if rules else []
        if rules and not upstreams:
            raise ValueError('no DNS server to pass the allowed queries to')
    except geoip.Unavailable:  # a list could not be downloaded: refused, and retried later
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise firewall.Refused('DNS filtering: %s' % (e if isinstance(e, ValueError) else 'unreadable rules'))
    out = []
    subnets = sorted({str(ipaddress.ip_interface(a).network) for x in links if x['name'] in local
                      for a in x['addrs']})
    for n, (sources, blocked, exempted, family, listed, forced) in enumerate(rules):
        devs = sorted({d for _, ds in sources for d in ds})
        matches = [' '.join(['iifname { %s }' % ', '.join('"%s"' % d for d in ds)] + ([match] if match else []))
                   for match, ds in sources]
        out.append({'port': PORT + n, 'matches': matches, 'devs': devs,
                    'conf': _config(PORT + n, devs, upstreams, blocked, exempted,
                                    (_local_names(udapi, ifmap), subnets) if family else None, forced)})
        if listed:
            warnings.append('DNS filtering on %s: %s approximated with public lists, not Ubiquiti\'s classification'
                            % (', '.join(devs), ', '.join(listed)))
        if family:
            warnings.append('DNS filtering on %s: the FAMILY category is approximated, their DNS queries go to '
                            'Cloudflare\'s family resolver%s' % (', '.join(devs), '' if forced else ' (no SafeSearch)'))
    return out


def apply(filters, state_dir, log, write):
    """Start, update or stop the instances. -> non-fatal failures."""
    def path(n):
        return os.path.join(state_dir, 'dnsfilter-%d.conf' % n)

    failed = []
    for n, f in enumerate(filters):
        try:
            with open(path(n)) as current:
                same = current.read() == f['conf']
        except FileNotFoundError:
            same = False
        if same and not net.run(['systemctl', 'is-active', '--quiet', SERVICE % n], check=False).returncode:
            continue
        write(path(n), f['conf'])
        log('DNS filtering: starting the resolver on port %d' % f['port'])
        res = net.run(['systemctl', 'restart', SERVICE % n], check=False)
        if res.returncode:  # the redirected clients get no DNS rather than unfiltered DNS
            failed.append('%s did not start: %s' % (SERVICE % n, res.stderr.strip()))
    n = len(filters)
    while os.path.exists(path(n)):
        os.unlink(path(n))
        net.run(['systemctl', 'stop', SERVICE % n], check=False)
        n += 1
    return failed
