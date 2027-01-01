"""IPv4 settings of the WAN interfaces, applied with systemd-networkd.

UniFi sends each WAN either as DHCP or with a fixed address. tuxgate writes one small systemd-networkd file per WAN
(its name starts with 50-tuxgate-, and no other file is ever touched). The default route of each WAN has a metric
that follows the priority UniFi gives it, so that every WAN has its own default route (see wan.py).

An interface is taken over only when nothing else manages it. An entry in ifupdown, netplan or NetworkManager, a
systemd-networkd file of someone else, or an address set by hand leaves the interface as it is, with a warning that
names what manages it: the machine may be administered through this very interface.
A WAN behind a VLAN is created by net.py (it is a link like any other VLAN) and configured here. The MAC override and
the DHCP options 60 and 77 (plain text) are applied; any other option cannot be sent by systemd-networkd and is
reported. A WAN whose IPv6 address comes from DHCPv6 gets the client and the router advertisements of networkd.
PPPoE and the other IPv6 modes of a WAN are not handled.
"""
import fnmatch
import glob
import ipaddress
import os
import re
import time

from . import net, pd, wan

WAIT = 8  # seconds to wait for a DHCP answer after the files were written
METRIC_STEP = 100  # route metric = UniFi priority (1 = best) x this
NETWORKD_DIRS = ('/etc/systemd/network', '/run/systemd/network', '/usr/lib/systemd/network')
IFUPDOWN_FILES = ('/etc/network/interfaces', '/etc/network/interfaces.d/*')
NETPLAN_FILES = ('/etc/netplan/*.yaml', '/run/netplan/*.yaml', '/lib/netplan/*.yaml')
NAME = re.compile(r'[A-Za-z0-9_.:-]{1,15}')  # a Linux interface name: it ends up inside a file
MAC = re.compile(r'[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}')
OPTIONS = {60: 'vendor_class', 77: 'user_class'}  # the DHCP options systemd-networkd can send, as plain text
TEXT = re.compile(r'[A-Za-z0-9 ._:/@+=-]{1,128}')  # printable and without a line break: it ends up inside a file


def _metric(udapi, uid):
    entries = ((udapi.get('services') or {}).get('wanFailover') or {}).get('wanInterfaces') or []
    for e in entries:
        ref = e.get('interface')
        if str(ref.get('id') if isinstance(ref, dict) else ref) == uid:
            try:
                return max(1, int(e.get('metric', 1))) * METRIC_STEP
            except (TypeError, ValueError):
                break
    return METRIC_STEP


def _gateway(udapi, network):
    """The default route of UniFi that leaves through this network: a fixed WAN has no other way to tell its gateway."""
    for r in udapi.get('routes/static') or []:
        if r.get('destination') != '0.0.0.0/0' or not r.get('enabled', True) or r.get('type', 'unicast') != 'unicast':
            continue
        for hop in r.get('nexthops') or []:
            try:
                gw = ipaddress.ip_address(hop.get('gateway'))
            except ValueError:
                continue
            if gw.version == 4 and gw in network:
                return str(gw)
    return None


def wanted(udapi, cfg, ifmap, warnings):
    """-> [{'dev', 'mode': 'dhcp' | 'static', 'addrs', 'gateway', 'metric'}] for the WANs tuxgate should configure."""
    by_id = {str((i.get('identification') or {}).get('id')): i for i in udapi.get('interfaces') or []}
    out = []
    for uid in sorted(wan.uids(udapi, cfg)):
        i = by_id.get(uid)
        kind = ((i or {}).get('identification') or {}).get('type')
        if kind not in ('ethernet', 'vlan') or not (i.get('status') or {}).get('enabled', True):
            continue  # PPPoE WANs: reported by net.wanted
        try:
            dev = ifmap(uid)
        except KeyError:
            if kind == 'vlan':
                warnings.append('%s : VLAN WAN whose parent port is not in [ports], WAN settings not applied' % uid)
            continue
        if not NAME.fullmatch(dev):
            warnings.append('%s : invalid interface name, WAN settings not applied' % uid[:20])
            continue
        vlan = None
        if kind == 'vlan':  # net.py creates the interface, this module configures it
            try:
                vlan = {'parent': ifmap(str(i['vlan']['interface']['id'])), 'vid': int(i['vlan']['id'])}
            except (KeyError, TypeError, ValueError):
                vlan = None
            if not vlan or not 1 <= vlan['vid'] <= 4094 or not NAME.fullmatch(vlan['parent']):
                warnings.append('%s : VLAN WAN without a usable VLAN id or parent port, WAN settings not applied' % uid)
                continue
        v4 = [a for a in i.get('addresses') or [] if a.get('version') == 'v4']
        dynamic = [a for a in v4 if a.get('type') == 'dynamic']
        fixed = [a for a in v4 if a.get('type') == 'static' and a.get('cidr')]
        if bool(dynamic) == bool(fixed):
            if dynamic:
                warnings.append('%s : DHCP and a fixed address together, WAN settings not applied' % uid)
            continue
        extra = _extras(i, uid, bool(dynamic), warnings)
        if any(a.get('version') == 'v6' and a.get('type') == 'dynamic' and a.get('origin') == 'dhcp'
               for a in i.get('addresses') or []):
            extra['dhcp6'] = True  # the address comes from DHCPv6, and networkd must accept the router advertisements
        metric = _metric(udapi, uid)
        if dynamic:
            if any(a.get('origin') != 'dhcp' for a in dynamic):
                warnings.append('%s : addressing not handled, WAN settings not applied' % uid)
                continue
            out.append(dict({'dev': dev, 'mode': 'dhcp', 'addrs': [], 'gateway': None, 'metric': metric}, **extra))
        else:
            addrs = [ipaddress.ip_interface(a['cidr']) for a in fixed]
            gateway = next(filter(None, (_gateway(udapi, a.network) for a in addrs)), None)
            if not gateway:
                warnings.append('%s : fixed WAN without a default route of UniFi in its network: no gateway' % uid)
            out.append(dict({'dev': dev, 'mode': 'static', 'addrs': [str(a) for a in addrs], 'gateway': gateway,
                             'metric': metric}, **extra))
        if vlan:
            out[-1]['vlan'] = vlan
    return out


def _extras(i, uid, dhcp, warnings):
    """MAC override and the DHCP options systemd-networkd can send. Everything else is reported, never guessed."""
    out = {}
    mac = (i.get('identification') or {}).get('macOverride')
    if mac:
        if isinstance(mac, str) and MAC.fullmatch(mac) and not int(mac[:2], 16) & 1:
            out['mac'] = mac.lower()
        else:
            warnings.append('%s : MAC override is not a valid unicast address, not applied' % uid)
    for o in (i.get('ipv4') or {}).get('dhcpOptions') or []:
        number, value = o.get('optionNumber'), o.get('value')
        key = OPTIONS.get(number) if dhcp else None
        if key and isinstance(value, str) and TEXT.fullmatch(value):
            out[key] = value
        else:
            warnings.append('%s : DHCP option %s is not applied (%s)' % (uid, number, 'systemd-networkd cannot send it'
                            if number not in OPTIONS else 'not a DHCP WAN or not a plain text value'))
    return out


def no_address(wans, live):
    """Messages for the WANs that UniFi sets up as DHCP and that have no IPv4 address: whatever configures them
    gives none (unplugged cable, silent DHCP server, or nothing configures the interface). Same for DHCPv6."""
    out = ['%s: set up as DHCP in UniFi but it has no IPv4 address: check the cable, the DHCP server and what '
           'configures this interface' % w['dev'] for w in wans if w['mode'] == 'dhcp'
           and not (live.get(w['dev']) or {}).get('v4')]
    return out + ['%s: set up as DHCPv6 in UniFi but it has no global IPv6 address: check that a DHCPv6 server '
                  'answers on this network' % w['dev'] for w in wans if w.get('dhcp6')
                  and not (live.get(w['dev']) or {}).get('v6')]


def _path(dev):
    return os.path.join(pd.NETWORKD_DIR, '%swan-%s.network' % (pd.PREFIX, dev))


def _render(w):
    head = '# Generated by tuxgate: do not edit\n[Match]\nName=%s\n' % w['dev']
    if w.get('mac'):
        head += '\n[Link]\nMACAddress=%s\n' % w['mac']
    head += '\n[Network]\n'
    if w.get('dhcp6'):  # explicit: networkd leaves the advertisements alone when this machine forwards IPv6
        head += 'DHCP=%s\nIPv6AcceptRA=yes\n' % ('yes' if w['mode'] == 'dhcp' else 'ipv6')
    elif w['mode'] == 'dhcp':
        head += 'DHCP=ipv4\n'
    if w['mode'] == 'dhcp':
        text = head + '\n[DHCPv4]\nRouteMetric=%d\n' % w['metric']
        if w.get('vendor_class'):
            text += 'VendorClassIdentifier=%s\n' % w['vendor_class']
        if w.get('user_class'):
            text += 'UserClass=%s\n' % w['user_class']
    else:
        text = head + ''.join('Address=%s\n' % a for a in w['addrs'])
        if w['gateway']:
            text += '\n[Route]\nGateway=%s\nMetric=%d\n' % (w['gateway'], w['metric'])
    if w.get('dhcp6'):  # UniFi asked for DHCPv6: ask the server even when the advertisements do not say to
        text += '\n[IPv6AcceptRA]\nDHCPv6Client=always\n'
    return text


def _read(patterns):
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            try:
                with open(path) as f:
                    yield path, f.read()
            except OSError:
                pass


def _uses(dev, text):
    return re.search(r'(^|[\s\'"\[,])%s($|[\s:\'"\],])' % re.escape(dev), text, re.M)


def _claimed_by(dev, ours):
    """Name of whatever else manages this interface, or None."""
    for _, text in _read(IFUPDOWN_FILES):
        for line in text.splitlines():
            words = line.split('#')[0].split()
            if len(words) > 1 and (words[0] in ('iface', 'auto', 'mapping') or words[0].startswith('allow-')) \
                    and dev in words[1:]:
                return 'ifupdown'
    for _, text in _read(NETPLAN_FILES):
        if _uses(dev, '\n'.join(l.split('#')[0] for l in text.splitlines())):
            return 'netplan'
    if not net.run(['systemctl', 'is-active', '--quiet', 'NetworkManager'], check=False).returncode:
        r = net.run(['nmcli', '-t', '-f', 'DEVICE,STATE', 'device'], check=False)
        if any(l.split(':')[0] == dev and l.split(':')[-1] != 'unmanaged' for l in r.stdout.splitlines()):
            return 'NetworkManager'
    if not ours:
        for path, text in _read(os.path.join(d, '*.network') for d in NETWORKD_DIRS):
            match = re.search(r'^\[Match\]\s*\n((?:[^\[\n][^\n]*\n?)*)', text, re.M)
            names = ' '.join(l.strip().split('=', 1)[1] for l in (match.group(1) if match else '').splitlines()
                             if l.strip().startswith('Name=')).split()
            if any(fnmatch.fnmatch(dev, n.lstrip('!')) != n.startswith('!') for n in names):
                return 'systemd-networkd (%s)' % os.path.basename(path)
        if net.live().get(dev, {}).get('v4'):
            return 'something else (it already has an address)'
    return None


def _networkd_running():
    def active():
        return not net.run(['systemctl', 'is-active', '--quiet', 'systemd-networkd'], check=False).returncode
    if not active():
        net.run(['systemctl', 'enable', '--now', 'systemd-networkd'], check=False)
    return active()


def apply(wans, state, log):
    """Write our systemd-networkd files and remove the ones no longer wanted. -> non-fatal failures."""
    old = set(state.get('wanif') or [])
    files, failed = {}, []
    for w in wans:
        path = _path(w['dev'])
        who = _claimed_by(w['dev'], path in old or os.path.exists(path))
        if who:
            failed.append('%s: managed by %s, left as it is' % (w['dev'], who))
        else:
            files[path] = _render(w)
    if files and not _networkd_running():
        failed.append('systemd-networkd cannot be started, the WAN settings are not applied')
        files = {}
    changed = pd._remove(old - set(files))
    for path, text in files.items():
        changed = pd._write(path, text) or changed
    state['wanif'] = sorted(files)
    if changed:
        log('WAN interfaces: systemd-networkd files updated')
        pd._reload([w['dev'] for w in wans if _path(w['dev']) in files])
    for w in wans:
        path = _path(w['dev'])
        if path in files and pd._network_file(w['dev']) != os.path.basename(path):
            failed.append('%s: another systemd-networkd file is used for it, the WAN is not configured' % w['dev'])
    deadline = time.monotonic() + (WAIT if changed else 0)  # a lease takes a few seconds to arrive
    while True:
        missing = no_address(wans, net.live())
        if not missing or time.monotonic() >= deadline:
            return failed + missing
        time.sleep(0.5)


def remove(state, log):
    """Give the WANs back to the system."""
    if pd._remove(state.get('wanif') or []):
        log('WAN interfaces: systemd-networkd files removed')
        pd._reload([])
    state['wanif'] = []
