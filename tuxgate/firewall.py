"""Traduction du pare-feu et du NAT UniFi (sémantique iptables) vers une table nftables dédiée.

Principe : en cas de doute, fermer. Une règle DROP/REJECT/saut non traduisible fait refuser
toute la configuration ; une règle d'autorisation non traduisible est omise avec un avertissement.
"""
import ipaddress
import os
import re

from . import geoip, traffic

TABLE = 'tuxgate'
BASE = {'INPUT': 'input', 'FORWARD': 'forward', 'OUTPUT': 'output'}
RULE_KEYS = {'id', 'target', 'description', 'enabled', 'log', 'originId', 'ipVersion', 'protocol', 'source',
             'destination', 'inInterface', 'outInterface', 'connectionState', 'icmpType', 'icmpv6Type',
             'chain', 'translation', 'negateInInterface', 'negateOutInterface', 'triggerTag'}
# Label tying a rule to the UniFi object that generated it: no effect on filtering, but only accepted in
# this exact form (every match criterion stays in the other fields of the rule)
TAG_TYPES = {'PREDEF_FW_RULE', 'TRAFFIC_ROUTE'}
TAG_ID = re.compile(r'(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')
END_KEYS = {'address', 'port', 'sets', 'mac'}
PROTO = {'tcp': 6, 'udp': 17, 'icmp': 1, 'icmpv6': 58, 'ipv6-icmp': 58, 'igmp': 2, 'gre': 47, 'esp': 50,
         'ah': 51, 'ospf': 89, 'ipip': 4, 'sctp': 132, 'ipv6': 41, 'pim': 103, 'vrrp': 112, 'udplite': 136}
ICMP4 = {'echo-reply': 0, 'destination-unreachable': 3, 'source-quench': 4, 'redirect': 5, 'echo-request': 8,
         'router-advertisement': 9, 'router-solicitation': 10, 'time-exceeded': 11, 'parameter-problem': 12,
         'timestamp-request': 13, 'timestamp-reply': 14, 'address-mask-request': 17, 'address-mask-reply': 18,
         'ping': 8, 'pong': 0}
ICMP6 = {'destination-unreachable': 1, 'packet-too-big': 2, 'time-exceeded': 3, 'parameter-problem': 4,
         'echo-request': 128, 'echo-reply': 129, 'router-solicitation': 133, 'router-advertisement': 134,
         'neighbor-solicitation': 135, 'neighbour-solicitation': 135, 'neighbor-advertisement': 136,
         'neighbour-advertisement': 136, 'redirect': 137, 'ping': 128, 'pong': 129}
STATES = {'new', 'established', 'related', 'invalid', 'untracked'}
# Sets tied to an interface's addresses. ALL_: every scope (link addresses included); without "ALL_":
# global scope only
LIVE_SET = re.compile(r'^((?:ALL_)?(?:ADDR|NET))v([46])_(.+)$')
WILDCARD = re.compile(r'[A-Za-z][A-Za-z0-9_.@-]{0,13}')  # interface prefix: never empty, never "*"


class Unsupported(Exception):
    pass


class Refused(Exception):
    """La configuration ne peut pas être appliquée sans affaiblir la protection."""


def _addr(text):
    """Adresse, réseau ou plage -> (famille, texte nft)."""
    try:
        if '-' in text:
            a, b = (ipaddress.ip_address(x.strip()) for x in text.split('-', 1))
            if a.version != b.version or a > b:
                raise ValueError
            return a.version, '%s-%s' % (a, b)
        n = ipaddress.ip_network(text.strip(), strict=False)
        return n.version, str(n)
    except (ValueError, TypeError):
        raise Unsupported('adresse « %s »' % str(text)[:60])


def _ports(text):
    out = []
    for p in str(text).split(','):
        m = re.fullmatch(r'\s*(\d{1,5})(?:[-:](\d{1,5}))?\s*', p)
        if not m:
            raise Unsupported('port « %s »' % str(text)[:60])
        a, b = int(m[1]), int(m[2] or m[1])
        if not 0 <= a <= b <= 65535:
            raise Unsupported('port « %s »' % str(text)[:60])
        out.append(str(a) if a == b else '%d-%d' % (a, b))
    return out


def _neg(text):
    text = str(text)
    return ('!= ', text[1:].strip()) if text.startswith('!') else ('', text)


def _comment(rule):
    text = re.sub(r'[^\w \[\]{}().:/+-]', '_', str(rule.get('description') or 'id %s' % rule.get('id')), flags=re.A)
    return ' comment "%s"' % text[:120]


class Firewall:
    def __init__(self, udapi, cfg, ifmap, live, warnings, policy=None, upnp=None, clamp=None, dnsfilter=(), wans=()):
        self.u, self.cfg, self.ifmap, self.live, self.warn = udapi, cfg, ifmap, live, warnings
        self.clamp = sorted(clamp or [])  # tunnel interfaces whose TCP MSS follows the path MTU
        self.policy = policy or {'rules': [], 'tables': {}}  # policy routing (see pbr.py)
        self.upnp = upnp   # {'wan': device}: chains miniupnpd fills (see lan.py)
        self.wans = wans   # Internet interfaces, whose traffic is counted per client
        self.dnsfilter = dnsfilter   # redirections to the filtering resolvers (see dnsfilter.py)
        self.ids = {}      # (préfixe, nom UniFi) -> identifiant nft
        self.sets = {}     # nom UniFi -> (type, {4: [...], 6: [...]} ou liste)
        self.dynamic = {}  # identifiant nft -> (genre, famille, interface Linux)
        self._load_sets()

    def ident(self, prefix, name):
        key = (prefix, name)
        if key not in self.ids:
            base = prefix + re.sub(r'\W', '_', name, flags=re.A)[:50]
            cand, n = base, 1
            while cand in self.ids.values():
                n += 1
                cand = '%s_%d' % (base, n)
            self.ids[key] = cand
        return self.ids[key]

    # --- listes ---------------------------------------------------------
    def _load_sets(self):
        for s in self.u.get('firewall/sets') or []:
            name, kind = s['identification']['name'], s['identification']['type']
            entries = s.get('entries') or []
            try:
                if kind == 'address':
                    fam = {4: [], 6: []}
                    for e in entries:
                        v, t = _addr(e)
                        fam[v].append(t)
                    self.sets[name] = (kind, fam)
                elif kind == 'port':
                    self.sets[name] = (kind, [p for e in entries for p in _ports(e)])
                elif kind == 'mac':
                    if not all(re.fullmatch(r'(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}', e) for e in entries):
                        raise Unsupported('MAC')
                    self.sets[name] = (kind, list(entries))
                else:
                    raise Unsupported('type %s' % kind)
            except Unsupported as e:
                # laissée absente : son utilisation dans un blocage fera refuser la configuration
                self.warn.append('liste %s non traduite : %s' % (name, e))
        every = {4: ['0.0.0.0/0'], 6: []}
        if self.cfg.guest_authorized == 'all':
            self.sets['authorized_guests'] = ('address', every)
        else:
            self.sets.setdefault('authorized_guests', ('address', {4: [], 6: []}))
        restricted = {4: [], 6: []}
        for n in self.cfg.guest_restricted:
            restricted[n.version].append(str(n))
        self.sets.setdefault('guest_restricted', ('address', restricted))
        self.sets.setdefault('guest_pre_allow', ('address', {4: [], 6: []}))

    def _live_set(self, name):
        m = LIVE_SET.match(name)
        if not m:
            return None
        try:
            dev = self.ifmap(m[3])
        except KeyError:
            return None
        ident = self.ident('s_', name)
        self.dynamic[ident] = (m[1], int(m[2]), dev)
        return int(m[2]), ident

    def _set(self, name):
        """-> (genre, {famille: identifiant}) ; crée la référence."""
        got = self._live_set(name)
        if got:
            return 'address', {got[0]: got[1]}
        if name not in self.sets:
            raise Unsupported('liste « %s » inconnue' % name)
        kind = self.sets[name][0]
        if kind == 'address':
            return kind, {4: self.ident('s4_', name), 6: self.ident('s6_', name)}
        return kind, {0: self.ident('s_', name)}

    @staticmethod
    def dynamic_elements(dynamic, live):
        """Contenu actuel des listes liées aux adresses d'interface."""
        out = {}
        for ident, (kind, fam, dev) in dynamic.items():
            key = ('all%d' if kind.startswith('ALL_') else 'v%d') % fam
            cidrs = [ipaddress.ip_interface(c) for c in live.get(dev, {}).get(key, [])]
            vals = {str(c.ip) if kind.endswith('ADDR') else str(c.network) for c in cidrs}
            out[ident] = sorted(vals)
        return out

    # --- règles ---------------------------------------------------------
    def _iface(self, value, negate=False):
        neg, name = _neg((value or {}).get('id'))
        if negate:  # negation through a separate flag (recent UniFi); without an interface, or doubled, it is ambiguous
            if neg or not value:
                raise Unsupported('ambiguous interface negation')
            neg = '!= '
        if name.endswith('+'):  # iptables wildcard (wgsrv+, vti+...) -> nftables wildcard; never a lone wildcard
            if not WILDCARD.fullmatch(name[:-1]):
                raise Unsupported('interface "%s"' % name[:30])
            return '%s"%s*"' % (neg, name[:-1])
        try:
            return '%s"%s"' % (neg, self.ifmap(name))
        except KeyError:
            raise Unsupported('interface « %s » inconnue' % name)

    def _endpoint(self, ep, side, fam):
        """-> (correspondances d'adresse, correspondances de port, impossible)"""
        ep = ep or {}
        extra = set(ep) - END_KEYS
        if extra:
            raise Unsupported('critère %s' % ', '.join(sorted(extra)))
        word = 'ip' if fam == 4 else 'ip6'
        addr, port, impossible = [], [], False
        if ep.get('address'):
            neg, text = _neg(ep['address'])
            v, t = _addr(text)
            if v != fam:
                impossible = not neg
            else:
                addr.append('%s %s %s%s' % (word, side, neg, t))
        if ep.get('mac'):
            neg, text = _neg(ep['mac'])
            if side != 'saddr' or not re.fullmatch(r'(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}', text):
                raise Unsupported('MAC')
            addr.append('ether saddr %s%s' % (neg, text))
        for s in ep.get('sets') or []:
            neg, name = _neg(s)
            kind, idents = self._set(name)
            if kind == 'address':
                if fam not in idents:
                    impossible = impossible or not neg
                else:
                    addr.append('%s %s %s@%s' % (word, side, neg, idents[fam]))
            elif kind == 'mac':
                if side != 'saddr':
                    raise Unsupported('MAC de destination')
                addr.append('ether saddr %s@%s' % (neg, idents[0]))
            else:
                port.append((neg, '@' + idents[0]))
        if ep.get('port'):
            neg, text = _neg(ep['port'])
            port.append((neg, '{ %s }' % ', '.join(_ports(text))))
        pw = 'sport' if side == 'saddr' else 'dport'
        return addr, ['th %s %s%s' % (pw, n, t) for n, t in port], any(n for n, _ in port) , impossible

    def matches(self, r):
        """Liste de correspondances nft (une par famille d'adresses)."""
        extra = set(r) - RULE_KEYS
        if extra:
            raise Unsupported('critère %s' % ', '.join(sorted(extra)))
        tag = r.get('triggerTag')
        if tag is not None and not (isinstance(tag, dict) and set(tag) == {'id', 'type'}
                                    and str(tag['type']) in TAG_TYPES and TAG_ID.fullmatch(str(tag['id']))):
            raise Unsupported('triggerTag')
        fams = {'v4only': (4,), 'v6only': (6,), 'both': (4, 6), None: (4, 6)}.get(r.get('ipVersion'))
        if fams is None:
            raise Unsupported('ipVersion %s' % r.get('ipVersion'))
        head = []
        for key, word in (('InInterface', 'iifname'), ('OutInterface', 'oifname')):
            value, negate = r.get(key[0].lower() + key[1:]), r.get('negate' + key)
            if value or negate:
                head.append('%s %s' % (word, self._iface(value, negate)))
        states = r.get('connectionState') or []
        if not set(states) <= STATES:
            raise Unsupported('état %s' % states)
        if states:
            head.append('ct state { %s }' % ', '.join(states))
        neg, proto = _neg(r.get('protocol') or 'all')
        proto = proto.lower()
        l4 = None
        if proto == 'tcp_udp':
            l4 = '%s{ 6, 17 }' % neg
        elif proto.isdigit() and 0 < int(proto) < 256:
            l4 = neg + proto
        elif proto in PROTO:
            l4 = '%s%d' % (neg, PROTO[proto])
        elif proto not in ('all', 'any', '0') or neg:
            raise Unsupported('protocole %s' % proto)
        out = []
        for fam in fams:
            m = [] if len(fams) == 2 and not (r.get('source') or r.get('destination')) else \
                ['meta nfproto ipv%d' % fam]
            sa, sp, sn, bad1 = self._endpoint(r.get('source'), 'saddr', fam)
            da, dp, dn, bad2 = self._endpoint(r.get('destination'), 'daddr', fam)
            if bad1 or bad2:
                continue
            tail = []
            if sp or dp:
                if l4 is None and not (sn or dn):
                    tail = ['meta l4proto { 6, 17 }']
                elif proto not in ('tcp', 'udp', 'tcp_udp', 'sctp') or neg:
                    raise Unsupported('ports avec le protocole %s%s' % ('!' if neg else '', proto))
            if l4 is not None:
                tail = ['meta l4proto ' + l4]
            for key, word, table in (('icmpType', 'icmp', ICMP4), ('icmpv6Type', 'icmpv6', ICMP6)):
                t = r.get(key)
                if t and t != 'any':
                    if not str(t).isdigit() and t not in table:
                        raise Unsupported('type ICMP %s' % t)
                    tail.append('%s type %d' % (word, int(t) if str(t).isdigit() else table[t]))
            line = ' '.join(m + head + sa + da + tail + sp + dp)
            if line not in out:
                out.append(line)
        return out

    def _filter(self):
        chains = {c['config']['name']: c for c in self.u.get('firewall/filter') or []}
        for need in ('INPUT', 'FORWARD'):
            if need not in chains:
                raise Refused('chaîne %s absente de la configuration reçue' % need)
        out = []
        for name, chain in chains.items():
            lines = []
            if name in BASE:
                policy = str(chain['config'].get('policy', 'ACCEPT')).lower()
                if policy not in ('accept', 'drop'):
                    raise Refused('politique %s inconnue' % policy)
                lines.append('type filter hook %s priority filter; policy %s;' % (BASE[name], policy))
                if name == 'FORWARD' and self.upnp:  # mapped ports, before the user rules, as UniFi does
                    lines.append('iifname "%s" oifname != "%s" jump miniupnpd' % ((self.upnp['wan'],) * 2))
                if name == 'INPUT':
                    lines.append('iifname "lo" accept')
                    for n in self.cfg.always_allow:
                        lines.append('%s saddr %s accept comment "safety always_allow"'
                                     % ('ip' if n.version == 4 else 'ip6', n))
                    for f in self.dnsfilter:  # redirected queries must pass whatever the network's own rules
                        lines += ['%s meta l4proto { 6, 17 } th dport %d ct status dnat accept' % (m, f['port'])
                                  for m in f['matches']]
            for r in chain.get('rules') or []:
                if not r.get('enabled', True):
                    continue
                target = str(r.get('target'))
                try:
                    if target in chains:
                        verdict = 'jump ' + self.ident('c_', target)
                    elif target == 'REJECT':
                        verdict = 'reject'
                    elif target in ('ACCEPT', 'DROP', 'RETURN'):
                        verdict = target.lower()
                    else:
                        raise Unsupported('action %s' % target)
                    log = ('log prefix "[UNIFI %s-%s] " ' % (re.sub(r'\W', '_', name)[:20], int(r.get('id', 0)))
                           if r.get('log') else '')
                    for m in self.matches(r):
                        lines.append(('%s counter %s%s%s' % (m, log, verdict, _comment(r))).lstrip())
                except Unsupported as e:
                    msg = 'règle « %s » (%s) : %s non géré' % (r.get('description') or r.get('id'), name, e)
                    if target in ('ACCEPT', 'RETURN'):
                        self.warn.append(msg + ', autorisation omise')
                    else:
                        raise Refused(msg)
            if chain['config'].get('logDefault'):
                lines.append('log prefix "[UNIFI %s-default] "' % re.sub(r'\W', '_', name)[:20])
            out.append((self.ident('c_', name), lines))
        return out

    def _nat(self):
        pre, post = [], []
        for r in self.u.get('firewall/nat') or []:
            if not r.get('enabled', True):
                continue
            try:
                chain, target, tr = r.get('chain'), r.get('target'), r.get('translation') or {}
                if chain not in ('PREROUTING', 'POSTROUTING'):
                    raise Unsupported('chaîne %s' % chain)
                if target == 'MASQUERADE' and chain == 'POSTROUTING':
                    verdict = 'masquerade'
                elif (target, chain) in (('DNAT', 'PREROUTING'), ('SNAT', 'POSTROUTING')):
                    v, addr = _addr(tr.get('address'))
                    if v == 6 and r.get('ipVersion') != 'v6only':
                        raise Unsupported('IPv6 NAT without ipVersion v6only')  # the match families must agree
                    if v == 4 and r.get('ipVersion') == 'v6only':
                        raise Unsupported('IPv4 translation in an IPv6 rule')
                    addr = addr.removesuffix('/32' if v == 4 else '/128')
                    if v == 6 and ('/' in addr or '-' in addr):
                        raise Unsupported('NAT to a network or range')
                    shown = '[%s]' % addr if v == 6 and tr.get('port') else addr
                    verdict = '%s ip%s to %s' % (target.lower(), '6' if v == 6 else '', shown)
                    if tr.get('port'):
                        p = _ports(tr['port'])
                        dst = str((r.get('destination') or {}).get('port') or '')
                        if len(p) > 1:
                            raise Unsupported('ports de traduction multiples')
                        if '-' in p[0] and dst:
                            if _ports(dst) != p:
                                raise Unsupported('décalage de plage de ports')
                            # même plage des deux côtés : le port est conservé
                        else:
                            verdict += ':' + p[0]
                elif target in ('ACCEPT', 'RETURN'):
                    verdict = target.lower()
                else:
                    raise Unsupported('action %s' % target)
                log = 'log prefix "[UNIFI NAT-%d] " ' % int(r.get('id', 0)) if r.get('log') else ''
                dest = pre if chain == 'PREROUTING' else post
                for m in self.matches(r):
                    dest.append('%s counter %s%s%s' % (m, log, verdict, _comment(r)))
            except Unsupported as e:
                self.warn.append('NAT « %s » : %s non géré, règle omise' % (r.get('description') or r.get('id'), e))
        return pre, post

    def _marks(self):
        """Packet marking for policy routing. A rule we cannot translate causes a refusal: traffic meant
        for a tunnel would otherwise leave unencrypted through the WAN."""
        out = []
        for e in self.policy['rules']:
            try:
                for m in self.matches(e['rule']):
                    out.append(('%s counter meta mark set 0x%08x%s' % (m, e['mark'], _comment(e['rule']))).lstrip())
            except Unsupported as ex:
                raise Refused('policy routing "%s": %s not handled'
                              % (str(e['rule'].get('description') or e['rule'].get('id'))[:60], ex))
        return out

    def render(self):
        chains = self._filter()
        pre, post = self._nat()
        marks = self._marks()
        countries = geoip.wanted(self.u, self.ifmap)
        pre[:0] = ['%s meta l4proto { 6, 17 } th dport 53 redirect to :%d' % (m, f['port'])
                   for f in self.dnsfilter for m in f['matches']]
        if self.upnp:
            pre.append('iifname "%s" jump prerouting_miniupnpd' % self.upnp['wan'])  # after the port forwards
            post.insert(0, 'oifname "%s" jump postrouting_miniupnpd' % self.upnp['wan'])
        out = ['# Généré par tuxgate : ne pas modifier',
               'table inet %s' % TABLE, 'delete table inet %s' % TABLE, 'table inet %s {' % TABLE]

        def add_set(ident, typ, elems, interval=True):
            out.append('  set %s { type %s;%s%s }' % (
                ident, typ, ' flags interval; auto-merge;' if interval else '',
                ' elements = { %s }' % ', '.join(elems) if elems else ''))

        dyn = self.dynamic_elements(self.dynamic, self.live)
        for (prefix, name), ident in self.ids.items():
            if prefix == 'c_':
                continue
            if ident in self.dynamic:
                add_set(ident, 'ipv4_addr' if self.dynamic[ident][1] == 4 else 'ipv6_addr', dyn[ident])
                continue
            kind, data = self.sets[name]
            if kind == 'address':
                fam = 4 if prefix == 's4_' else 6
                add_set(ident, 'ipv4_addr' if fam == 4 else 'ipv6_addr', data[fam])
            elif kind == 'port':
                add_set(ident, 'inet_service', data)
            else:
                add_set(ident, 'ether_addr', data, interval=False)
        base = {self.ident('c_', n) for n in BASE}
        for ident, _ in chains:  # déclarées d'abord : les sauts peuvent viser une chaîne définie plus loin
            if ident not in base:
                out.append('  chain %s { }' % ident)
        if self.upnp:
            out += ['  chain %s { }' % c for c in ('miniupnpd', 'prerouting_miniupnpd', 'postrouting_miniupnpd')]
        for ident, lines in chains:
            out += ['  chain %s {' % ident] + ['    ' + x for x in lines] + ['  }']
        for ident, hook, prio, lines in (('nat_pre', 'prerouting', 'dstnat', pre),
                                         ('nat_post', 'postrouting', 'srcnat', post)):
            out += ['  chain %s {' % ident, '    type nat hook %s priority %s; policy accept;' % (hook, prio)]
            out += ['    ' + x for x in lines] + ['  }']
        if self.wans:
            out += traffic.rules(self.wans)
        if marks:
            out += ['  chain pbr_mark {', '    type filter hook prerouting priority mangle; policy accept;']
            out += ['    ' + x for x in marks] + ['  }']
        if self.clamp:
            # TCP handshakes crossing a tunnel advertise an MSS that fits the route's MTU (clampMSSToPMTU)
            names = ', '.join('"%s"' % n for n in self.clamp)
            out += ['  chain mss_clamp {', '    type filter hook forward priority mangle; policy accept;']
            out += ['    %s { %s } tcp flags syn tcp option maxseg size set rt mtu' % (w, names)
                    for w in ('iifname', 'oifname')] + ['  }']
        if countries:
            # downloaded on first use, unless gw.conf names its own file
            if getattr(self.cfg, 'geoip_download', False) and not os.path.exists(self.cfg.geoip_database):
                geoip.update(self.cfg.geoip_database, countries['countries'])
            table = geoip.load(self.cfg.geoip_database, countries['countries'])
            out += geoip.render(table, countries['devs'], self.cfg.always_allow, countries['action'],
                                countries['direction'])
        return '\n'.join(out + ['}', ''])


def refresh_script(dynamic, live):
    """Met à jour les listes d'adresses (WAN en DHCP) sans recharger la table."""
    out = []
    for ident, vals in Firewall.dynamic_elements(dynamic, live).items():
        out.append('flush set inet %s %s' % (TABLE, ident))
        if vals:
            out.append('add element inet %s %s { %s }' % (TABLE, ident, ', '.join(vals)))
    return '\n'.join(out) + '\n'
