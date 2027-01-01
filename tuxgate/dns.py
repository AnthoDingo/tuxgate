"""DHCP et DNS local : services.dhcpServers et services.dnsForwarder -> dnsmasq."""
import ipaddress
import re

HOST = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*$')
MAC = re.compile(r'(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}')
DHCP_KEYS = {'enabled', 'interfaces', 'name', 'leaseTime', 'ipVersion', 'rangeStart', 'rangeStop', 'staticLeases',
             'dnsServers', 'gatewayAddress', 'domain', 'ipv4Netmask', 'conflictChecking', 'dhcpBoot', 'options'}
# Options tuxgate or dnsmasq already manage (mask, router, DNS, domain, lease times, message type...): never overridden
RESERVED_OPTIONS = {0, 1, 3, 6, 15, 50, 51, 53, 54, 55, 58, 59, 61, 255}
OPTION_TEXT = re.compile(r'[A-Za-z0-9._:/-]{1,128}')
BOOT_FILE = re.compile(r'[A-Za-z0-9._\\/-]{1,128}')  # backslashes appear in Windows PXE paths; no space or comma
# Serveur IPv6 : seules les annonces de routeur seules (« ra-only ») sont traduites, avec le préfixe de 64 bits
# présent sur l'interface (« constructor ») : il peut venir d'une délégation de préfixe gérée par le système
V6_KEYS = {'enabled', 'interfaces', 'name', 'leaseTime', 'ipVersion', 'rangeStart', 'dnsServers',
           'routerAdvertisement', 'rangeConstructor', 'ipv6Modes', 'ipv6PrefixLength', 'ipExclusion'}


def ip4(v):
    return str(ipaddress.IPv4Address(v))


def _custom_options(s, tag, label, body, warnings):
    """DHCP options set by hand in UniFi, and the PXE boot file. A value we cannot check strictly is skipped."""
    for o in s.get('options') or []:
        try:
            num = int(o['optionNumber'])
            parts = str(o['value']).split(',')
            if not 1 <= num <= 254 or num in RESERVED_OPTIONS:
                raise ValueError('option %d not allowed' % num)
            for p in parts:
                if not OPTION_TEXT.fullmatch(p):
                    raise ValueError('option %d: invalid value' % num)
            # the gateway forces option 150 (Cisco TFTP) because clients do not ask for it; the others go by request
            body.append('dhcp-option%s=tag:%s,%d,%s' % ('-force' if num == 150 else '', tag, num, ','.join(parts)))
        except (KeyError, TypeError, ValueError) as e:
            warnings.append('DHCP %s: custom option skipped (%s)' % (label, str(e)[:40] if isinstance(e, ValueError)
                                                                      else e.__class__.__name__))
    boot = s.get('dhcpBoot')
    if boot:
        try:
            if not BOOT_FILE.fullmatch(str(boot['filename'])):
                raise ValueError('file name')
            server = ',,' + ip4(boot['serverIP']) if boot.get('serverIP') else ''
            body.append('dhcp-boot=tag:%s,%s%s' % (tag, boot['filename'], server))
        except (KeyError, TypeError, ValueError) as e:
            warnings.append('DHCP %s: PXE boot skipped (%s)' % (label, str(e)[:40] if isinstance(e, ValueError)
                                                                else e.__class__.__name__))


def host(v):
    v = str(v)
    if not HOST.fullmatch(v) or '\n' in v:
        raise ValueError('invalid name: %r' % v[:60])
    return v


def _router_advertisement(s, label, ifmap, listen, body, warnings):
    """Annonces de routeur IPv6 d'un serveur DHCP v6. Tout ce qui n'est pas vérifié reste désactivé."""
    extra = set(s) - V6_KEYS
    if extra:
        warnings.append('DHCP %s : options ignorées : %s' % (label, ', '.join(sorted(extra))))
    modes, plen = s.get('ipv6Modes') or [], int(s.get('ipv6PrefixLength', 64))
    if modes != ['ra-only'] or plen != 64:
        warnings.append('DHCP %s : IPv6 non géré (modes %s, préfixe /%d), aucune annonce de routeur'
                        % (label, ','.join(map(str, modes))[:40] or 'aucun', plen))
        return
    if 'enable-ra' not in body:
        body.append('enable-ra')
    for i in s.get('interfaces') or []:
        dev = ifmap(str(i['id']))
        listen.append(dev)
        body.append('dhcp-range=set:%s,::,constructor:%s,ra-only,64,%d'
                    % (dev, dev, max(120, int(s.get('leaseTime', 86400)))))
    dns6 = []
    for d in s.get('dnsServers') or []:
        try:
            ip = ipaddress.ip_address(str(d))
        except ValueError:
            ip = None
        if ip is not None and ip.version == 6:
            dns6.append('[%s]' % ip)
        else:
            warnings.append('DHCP %s: DNS server "%s" is not an IPv6 address, not advertised' % (label, str(d)[:40]))
    if dns6:  # sent in the router advertisements (RDNSS); tagged by interface name
        for i in s.get('interfaces') or []:
            body.append('dhcp-option=tag:%s,option6:dns-server,%s' % (ifmap(str(i['id'])), ','.join(dns6)))
    prio = (s.get('routerAdvertisement') or {}).get('priority')
    if prio in ('high', 'low'):  # same interval and lifetime as the UniFi gateway writes for "high"
        for i in s.get('interfaces') or []:
            body.append('ra-param=%s,%s,600,1800' % (ifmap(str(i['id'])), prio))
    elif prio not in (None, 'medium'):
        warnings.append('DHCP %s: router advertisement priority "%s" not handled, default used' % (label, str(prio)[:20]))


def render(udapi, ifmap, lease_file, warnings, ipv6=True):
    svc = udapi.get('services') or {}
    fwd = svc.get('dnsForwarder') or {}
    out = ['# Généré par tuxgate : ne pas modifier', 'bind-dynamic', 'except-interface=lo',
           'no-hosts', 'domain-needed', 'dhcp-authoritative', 'dhcp-leasefile=%s' % lease_file]
    listen, body = [], []
    for i in fwd.get('listenInterfaces') or []:
        listen.append(ifmap(str(i['id'])))

    if fwd.get('enabled'):
        ups = [str(ipaddress.ip_address(d['address'])) for d in (udapi.get('system') or {}).get('dnsServers') or []
               if d.get('address')]
        if ups:
            body += ['no-resolv'] + ['server=%s' % u for u in ups]
        if fwd.get('forwardBehavior') == 'allServers':
            body.append('all-servers')
        own = []  # names of the gateway itself (no address)
        for r in fwd.get('hostRecords') or []:
            try:
                name = str(r['hostName'])
                addr = None if r['address'] is None else str(ipaddress.ip_address(r['address']['address']))
                if name.startswith('*.'):
                    if addr is None:
                        raise ValueError('wildcard %r without an address' % name[:60])
                    body.append('address=/%s/%s' % (host(name[2:]), addr))
                    continue
                names = [host(name[:-1] if name.endswith('.') else name)]
                if r.get('registerNonQualified') and '.' in names[0]:
                    names.append(names[0].split('.')[0])
                if addr is None:
                    own += names
                else:
                    body.append('host-record=%s,%s' % (','.join(names), addr))
            except (KeyError, TypeError, ValueError) as e:
                warnings.append('DNS record skipped: %s' % e)
        if own:
            # as the UniFi gateway does: each client gets the gateway's address on its own network
            body.append('localise-queries')
            body += ['interface-name=%s,%s' % (n, d) for n in own for d in listen]
            if not listen:
                warnings.append('DNS: no listening network, the names of the gateway are not served')
    else:
        body.append('port=0')

    checks = []  # conflictChecking of every IPv4 server
    for s in svc.get('dhcpServers') or []:
        if not s.get('enabled'):
            continue
        label = str(s.get('name'))[:60]
        if s.get('ipVersion', 'v4') != 'v4':
            if ipv6:
                _router_advertisement(s, label, ifmap, listen, body, warnings)
            else:
                warnings.append('DHCP %s : IPv6 non géré' % label)
            continue
        extra = set(s) - DHCP_KEYS
        if extra:
            warnings.append('DHCP %s : options ignorées : %s' % (label, ', '.join(sorted(extra))))
        prefix = int(s['ipv4Netmask'])
        mask = str(ipaddress.ip_network('0.0.0.0/%d' % prefix).netmask)
        for i in s.get('interfaces') or []:
            dev = ifmap(str(i['id']))
            listen.append(dev)
            tag = re.sub(r'\W', '_', dev)
            body.append('dhcp-range=set:%s,%s,%s,%s,%d' % (
                tag, ip4(s['rangeStart']), ip4(s['rangeStop']), mask, max(120, int(s.get('leaseTime', 86400)))))
            if s.get('gatewayAddress'):
                body.append('dhcp-option=tag:%s,option:router,%s' % (tag, ip4(s['gatewayAddress'])))
            if s.get('dnsServers'):
                body.append('dhcp-option=tag:%s,option:dns-server,%s' % (tag, ','.join(map(ip4, s['dnsServers']))))
            if s.get('domain'):
                body.append('dhcp-option=tag:%s,option:domain-name,%s' % (tag, host(s['domain'])))
            _custom_options(s, tag, label, body, warnings)
        checks.append(s.get('conflictChecking', True))
        for lease in s.get('staticLeases') or []:
            mac = str(lease.get('id'))
            if mac == '00:00:00:00:00:00':  # entrée fictive du contrôleur
                continue
            if not MAC.fullmatch(mac) or not lease.get('addresses'):
                warnings.append('bail fixe ignoré : %r' % mac[:40])
                continue
            body.append('dhcp-host=%s,%s' % (mac.lower(), ip4(lease['addresses'][0])))
    if checks and not any(checks):
        body.append('no-ping')  # dnsmasq checks an address is free before offering it; the setting is global
    elif not all(checks):
        warnings.append('DHCP: address conflict checking cannot be turned off for some networks only, left on')
    if not listen:
        return None
    return '\n'.join(out + ['interface=%s' % d for d in dict.fromkeys(listen)] + body) + '\n'
