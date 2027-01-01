"""Services for the local networks: UPnP / NAT-PMP (miniupnpd), IGMP proxy (igmpproxy), mDNS relay (avahi).

Each daemon comes from the distribution and gets a configuration written here. A setting that is not understood
leaves the service off, with a warning: nothing is opened or relayed on a guess.

UPnP port mappings go into chains of tuxgate's own nftables table, jumped to from the places a UniFi gateway uses.
Reloading the ruleset empties them, so miniupnpd is restarted each time and restores them from its lease file.
"""
import ipaddress
import os
import re
import shutil

from . import firewall, net

UPNP_KEYS = {'enabled', 'secureMode', 'NATPMP', 'wanInterface', 'lanInterfaces', 'acl'}
ACL_KEYS = {'id', 'action', 'externalPort', 'localPort', 'source'}
IGMP_KEYS = {'enabled', 'igmp', 'mld', 'upstream', 'downstreams'}
MDNS_KEYS = {'enabled', 'interfaces', 'reflectFilter'}
AVAHI_DROPIN = '/etc/systemd/system/avahi-daemon.service.d/50-tuxgate.conf'
# name -> (configuration file in the state directory, service, program)
SERVICES = {'upnp': ('miniupnpd.conf', 'tuxgate-upnp.service', 'miniupnpd'),
            'igmp': ('igmpproxy.conf', 'tuxgate-igmpproxy.service', 'igmpproxy'),
            'mdns': ('avahi.conf', 'avahi-daemon.service', 'avahi-daemon')}


def _ports(text):
    m = re.fullmatch(r'(\d{1,5})(?:-(\d{1,5}))?', str(text))
    if not m or not int(m[1]) <= int(m[2] or m[1]) <= 65535:
        raise ValueError('invalid port %r' % str(text)[:20])
    return str(text)


def _check(conf, keys):
    unknown = sorted(set(conf) - keys)
    if unknown:
        raise ValueError('unknown settings: %s' % ', '.join(unknown))


def _dev(ifmap, uid):
    try:
        return ifmap(str(uid))
    except KeyError:
        raise ValueError('unknown interface %r' % str(uid)[:30])


def _upnp(conf, ifmap, links, warnings, state_dir):
    _check(conf, UPNP_KEYS)
    wan = _dev(ifmap, (conf.get('wanInterface') or {}).get('id'))
    local = {x['name'] for x in links if x['kind'] == 'bridge' and x['addrs']}
    lans = [_dev(ifmap, i.get('id')) for i in conf.get('lanInterfaces') or []]
    if not lans or not set(lans) <= local:
        raise ValueError('the interfaces must be local networks')
    secure = conf.get('secureMode') is not False
    if not secure:
        warnings.append('UPnP: secure mode is off, a device can open ports towards another one')
    out = ['ext_ifname=' + wan] + ['listening_ip=' + d for d in lans] + [
        'enable_upnp=yes', 'enable_natpmp=%s' % ('yes' if conf.get('NATPMP') else 'no'),
        'secure_mode=%s' % ('yes' if secure else 'no'), 'system_uptime=yes', 'ipv6_disable=yes',
        'lease_file=' + os.path.join(state_dir, 'upnp.leases'),
        'upnp_table_name=' + firewall.TABLE, 'upnp_nat_table_name=' + firewall.TABLE,
        'upnp_forward_chain=miniupnpd', 'upnp_nat_chain=prerouting_miniupnpd',
        'upnp_nat_postrouting_chain=postrouting_miniupnpd']
    for rule in conf.get('acl') or []:
        _check(rule, ACL_KEYS)
        if rule.get('action') not in ('allow', 'deny'):
            raise ValueError('unknown ACL action %r' % str(rule.get('action'))[:20])
        source = ipaddress.ip_network(str(rule.get('source')), strict=False)
        if source.version != 4:
            raise ValueError('ACL source is not IPv4')
        out.append('%s %s %s %s' % (rule['action'], _ports(rule.get('externalPort')), source,
                                    _ports(rule.get('localPort'))))
    return {'conf': '\n'.join(out) + '\n', 'wan': wan}


def _igmp(conf, ifmap, links, warnings, ports):
    _check(conf, IGMP_KEYS)
    up = _dev(ifmap, (conf.get('upstream') or {}).get('interface'))
    down = [_dev(ifmap, d) for d in conf.get('downstreams') or []]
    if not down or up in down:
        raise ValueError('needs downstream networks other than the upstream')
    if conf.get('mld') not in (None, 'disabled'):
        warnings.append('IGMP proxy: MLD (IPv6) is not handled')
    out = ['quickleave', 'phyint %s upstream ratelimit 0 threshold 1' % up,
           '\taltnet 0.0.0.0/0']  # IPTV sources are rarely in the WAN's own subnet
    out += ['phyint %s downstream ratelimit 0 threshold 1' % d for d in down]
    others = sorted(({x['name'] for x in links} | set(ports)) - set(down) - {up})
    out += ['phyint %s disabled' % d for d in others]
    return {'conf': '\n'.join(out) + '\n'}


def _mdns(conf, ifmap):
    _check(conf, MDNS_KEYS)
    devs = sorted({_dev(ifmap, i.get('id')) for i in conf.get('interfaces') or []})
    if len(devs) < 2:
        return None  # a single network: there is nothing to relay
    if conf.get('reflectFilter'):
        raise ValueError('service filters are not handled, and relaying everything would go further than asked')
    return {'conf': '[server]\nuse-ipv4=yes\nuse-ipv6=yes\nallow-interfaces=%s\n\n[reflector]\n'
                    'enable-reflector=yes\n\n[publish]\ndisable-publishing=yes\n' % ','.join(devs)}


def wanted(udapi, ifmap, links, ports, state_dir, warnings):
    """-> {'upnp': {'conf', 'wan'} or None, 'igmp': {'conf'} or None, 'mdns': {'conf'} or None}"""
    services = udapi.get('services') or {}
    out = {}
    for name, key, label, build in (
            ('upnp', 'upnp', 'UPnP', lambda c: _upnp(c, ifmap, links, warnings, state_dir)),
            ('igmp', 'igmpProxy', 'IGMP proxy', lambda c: _igmp(c, ifmap, links, warnings, ports)),
            ('mdns', 'mdns', 'mDNS relay', lambda c: _mdns(c, ifmap))):
        conf = services.get(key) or {}
        try:
            out[name] = build(conf) if conf.get('enabled') else None
        except (ValueError, TypeError, AttributeError) as e:
            warnings.append('%s: %s, not started' % (label, e))
            out[name] = None
    return out


def _systemctl(*args):
    return net.run(['systemctl'] + list(args), check=False)


def _stop(name, path):
    """Only for a service we configured (its file is there)."""
    if not os.path.exists(path):
        return
    os.unlink(path)
    if name == 'mdns':  # give avahi its own configuration back
        if os.path.exists(AVAHI_DROPIN):
            os.unlink(AVAHI_DROPIN)
        _systemctl('daemon-reload')
        _systemctl('try-restart', SERVICES[name][1])
    else:
        _systemctl('stop', SERVICES[name][1])


def apply(wanted, state_dir, log, write):
    """Start, restart or stop the three services. -> non-fatal failures."""
    failed = []
    for name, (filename, service, program) in SERVICES.items():
        path, want = os.path.join(state_dir, filename), (wanted or {}).get(name)
        if not want:
            _stop(name, path)
            continue
        if not shutil.which(program):
            failed.append('%s is not installed, %s is not provided' % (program, name))
            continue
        try:
            with open(path) as f:
                same = f.read() == want['conf']
        except FileNotFoundError:
            same = False
        # UPnP: always, the ruleset just loaded has empty chains
        if same and name != 'upnp' and not _systemctl('is-active', '--quiet', service).returncode:
            continue
        write(path, want['conf'])
        if name == 'mdns':
            write(AVAHI_DROPIN, '# Generated by tuxgate: do not edit\n[Service]\nExecStart=\n'
                                'ExecStart=/usr/sbin/avahi-daemon -s -f %s\n' % path)
            _systemctl('daemon-reload')
        log('%s: starting %s' % (name, program))
        res = _systemctl('restart', service)
        if res.returncode:
            failed.append('%s did not start: %s' % (service, res.stderr.strip()))
    return failed
