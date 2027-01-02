"""IPsec site to site: vpn/ipsec/site-to-site + the interface of type tunnel (mode vti) -> a VTI link and a
strongSwan (swanctl) connection.

Route based: UniFi routes the networks of the other site through the VTI interface, strongSwan matches the
traffic with a mark equal to the key of the interface. Keys and marks are chosen here (UniFi's own derivation
is not known): they only have to agree between the interface and the connection.

The pre-shared key never appears in a command line: it goes to a file only root can read. A tunnel whose data is
invalid, or whose algorithms are not in the safe lists below, is ignored with a warning: it stays closed.
"""
import ipaddress
import os
import re

from . import net
from .dns import HOST

ID = re.compile(r'vti(\d{1,4})')
CONF = '/etc/swanctl/conf.d/tuxgate.conf'
SETTINGS = '/etc/strongswan.d/tuxgate.conf'
SETTINGS_TEXT = '# Written by tuxgate\ncharon-systemd {\n  install_routes = no\n}\ncharon {\n  install_routes = no\n}\n'
SERVICE = 'strongswan.service'
KEY_BASE = 0x49500000  # interface key and mark: KEY_BASE + the number of the tunnel (pbr.py marks are 0x7e......)
DEFAULT_MTU = 1419
# Safe lists: anything else is refused, whatever the controller asks for
ENCRYPTION = {'aes128', 'aes192', 'aes256'}
HASH = {'sha1', 'sha256', 'sha384', 'sha512'}  # integrity and pseudo-random function (HMAC: SHA-1 is still sound)
GROUPS = {14: 'modp2048', 15: 'modp3072', 16: 'modp4096', 17: 'modp6144', 18: 'modp8192',
          19: 'ecp256', 20: 'ecp384', 21: 'ecp521'}
DPD_ACTIONS = {'restart': 'restart', 'clear': 'clear', 'none': 'none', 'hold': 'trap'}
SECRET = re.compile(r'[\x21\x23-\x5b\x5d-\x7e]{8,128}')  # printable ASCII without space, quote and backslash


def names(udapi):
    """Linux names of the VTI interfaces UniFi declares: the firewall and the routes may cite them."""
    out = {}
    for i in udapi.get('interfaces') or []:
        ident = i.get('identification') or {}
        if ident.get('type') == 'tunnel' and ID.fullmatch(str(ident.get('id'))):
            out[str(ident['id'])] = str(ident['id'])
    return out


def _addr(value, what):
    ip = ipaddress.ip_address(str(value))
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
        raise ValueError('%s is not a usable IPv4 address' % what)
    return str(ip)


def _seconds(value, what, low=60, high=2592000):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError('%s is not a number of seconds' % what)
    return '%ds' % value


def _proposal(ciphers, what, pfs=False):
    """-> a swanctl proposal list from [{encryption, hash, dhGroup}]; ValueError for anything not in the safe lists."""
    if not isinstance(ciphers, list) or not ciphers or len(ciphers) > 8:
        raise ValueError('%s: no algorithms' % what)
    out = []
    for c in ciphers:
        enc, hsh, group = str(c.get('encryption')), str(c.get('hash')), c.get('dhGroup')
        if enc not in ENCRYPTION or hsh not in HASH:
            raise ValueError('%s: %s-%s is not in the safe list' % (what, enc, hsh))
        parts = [enc, hsh]
        if group not in (None, 0, ''):
            if group not in GROUPS:
                raise ValueError('%s: Diffie-Hellman group %s is not in the safe list' % (what, group))
            parts.append(GROUPS[group])
        elif not pfs:
            raise ValueError('%s: no Diffie-Hellman group' % what)
        out.append('-'.join(parts))
    return ','.join(dict.fromkeys(out))


def _identity(ident, what):
    """-> swanctl identity ("@name" for a name, the address otherwise), or None when none is given."""
    if not ident:
        return None
    kind, value = str(ident.get('type')), str(ident.get('value'))
    if kind == 'fqdn' and HOST.fullmatch(value):
        return '@' + value
    if kind in ('ip', 'address', 'ipv4'):
        return _addr(value, what)
    raise ValueError('%s: type %s not handled' % (what, kind))


def _subnets(values, what):
    nets = [ipaddress.ip_network(str(x), strict=False) for x in values or []]
    if any(n.version != 4 for n in nets):
        raise ValueError('%s: IPv6 not handled' % what)
    return ','.join(str(n) for n in nets) or '0.0.0.0/0'


def _build(vpn, ifaces, warnings):
    """-> the link of one tunnel; ValueError / KeyError / TypeError when its data is invalid."""
    uid = str((vpn.get('localAddress') or {}).get('id'))
    m = ID.fullmatch(uid)
    iface = ifaces.get(uid)
    if not m or iface is None or (iface.get('tunnel') or {}).get('mode') != 'vti':
        raise ValueError('no VTI interface %s' % uid[:20])
    tunnel = iface['tunnel']
    if not (iface.get('status') or {}).get('enabled', True):
        return None
    if vpn.get('type') != 'tunnel':
        raise ValueError('type %s not handled' % str(vpn.get('type'))[:20])
    if (tunnel.get('localAddress') or {}).get('source') != 'static':
        raise ValueError('local address must be a fixed one')
    if iface.get('addresses'):
        warnings.append('%s: an address on the tunnel is not handled, ignored' % uid)
    local = _addr(tunnel['localAddress']['address'], 'local address')
    remote = _addr(tunnel['remoteAddress'], 'remote address')
    version = {'v1': '1', 'v2': '2'}.get(str(vpn.get('ikeVersion')))
    if version is None:
        raise ValueError('IKE version %s not handled' % str(vpn.get('ikeVersion'))[:10])
    if vpn.get('aggressiveMode'):
        raise ValueError('aggressive mode sends a hash of the key in clear: refused')
    secret = vpn.get('preSharedKey')
    if not isinstance(secret, str) or not SECRET.fullmatch(secret):
        raise ValueError('pre-shared key missing or with characters that are not handled (8 to 128 printable ASCII)')
    key = KEY_BASE + int(m.group(1))
    local_id = _identity(vpn.get('localIdentifier'), 'local identifier')
    remote_id = _identity(vpn.get('remoteIdentifier'), 'remote identifier')
    dpd = DPD_ACTIONS.get(str(vpn.get('dpdAction', 'restart')))
    if dpd is None:
        raise ValueError('dead peer action %s not handled' % str(vpn.get('dpdAction'))[:10])
    conn = ['version = ' + version, 'local_addrs = ' + local, 'remote_addrs = ' + remote,
            'proposals = ' + _proposal(vpn.get('ikeCiphers'), 'IKE'),
            'rekey_time = ' + _seconds(vpn.get('ikeLifetime', 28800), 'IKE lifetime'),
            'dpd_delay = ' + _seconds(vpn.get('dpdDelay', 30), 'dead peer delay', 1, 3600),
            'fragmentation = ' + ('yes' if vpn.get('fragmentation') in ('yes', True, 'force') else 'no'),
            'keyingtries = 0']
    if version == '1':
        conn.append('dpd_timeout = ' + _seconds(vpn.get('dpdTimeout', 120), 'dead peer timeout', 1, 3600))
    start = 'start' if vpn.get('startupAction', 'start') == 'start' else 'none'
    child = ['local_ts = ' + _subnets(vpn.get('localSubnets'), 'local networks'),
             'remote_ts = ' + _subnets(vpn.get('remoteSubnets'), 'remote networks'),
             'mark_in = 0x%08x' % key, 'mark_out = 0x%08x' % key,
             'esp_proposals = ' + _proposal(vpn.get('espCiphers'), 'ESP', pfs=True),
             'rekey_time = ' + _seconds(vpn.get('espLifetime', 3600), 'ESP lifetime'),
             'dpd_action = ' + dpd, 'start_action = ' + start]
    mtu = (iface.get('status') or {}).get('mtu', DEFAULT_MTU)
    if isinstance(mtu, bool) or not isinstance(mtu, int) or not 576 <= mtu <= 1500:
        mtu = DEFAULT_MTU
    return {'name': uid, 'kind': 'vti', 'addrs': [], 'addrs6': [], 'local': local, 'remote': remote, 'key': key,
            'mtu': mtu, 'ike': 'tg-' + uid, 'version': int(version), 'conn': conn, 'local_id': local_id,
            'remote_id': remote_id or remote, 'child': child, 'secret': secret,
            'clamp': ((iface.get('ipv4') or {}).get('mssClamping') or {}).get('clampMSSToPMTU') is True}


def wanted(udapi, warnings):
    """-> the links of the enabled tunnels that can be applied."""
    ifaces = {str((i.get('identification') or {}).get('id')): i for i in udapi.get('interfaces') or []
              if (i.get('identification') or {}).get('type') == 'tunnel'}
    out = []
    entries = udapi.get('vpn/ipsec/site-to-site') or []
    for vpn in entries if isinstance(entries, list) else []:
        if not isinstance(vpn, dict) or not vpn.get('enabled', True):
            continue
        uid = str((vpn.get('localAddress') or {}).get('id'))[:20]
        try:
            link = _build(vpn, ifaces, warnings)
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            why = e.__class__.__name__ if isinstance(e, (KeyError, TypeError, AttributeError)) \
                else ' '.join(str(e).split())[:100]
            warnings.append('IPsec %s: tunnel ignored, %s' % (uid, why))
            continue
        if link and link['name'] not in {x['name'] for x in out}:
            out.append(link)
    return out


def render(links):
    """-> the swanctl file: connections and secrets of the tunnels."""
    conns, secrets = [], []
    for x in links:
        local = ['auth = psk'] + (['id = ' + x['local_id']] if x['local_id'] else [])
        conns.append('  %s {\n%s\n    local {\n%s\n    }\n    remote {\n      auth = psk\n      id = %s\n    }\n'
                     '    children {\n      %s {\n%s\n      }\n    }\n  }' % (
                         x['ike'], '\n'.join('    ' + c for c in x['conn']), '\n'.join('      ' + c for c in local),
                         x['remote_id'], x['ike'], '\n'.join('        ' + c for c in x['child'])))
        secrets.append('  ike-%s {\n    id = %s\n    secret = "%s"\n  }' % (x['ike'], x['remote_id'], x['secret']))
    return ('# Written by tuxgate from the UniFi configuration: do not edit\nconnections {\n%s\n}\nsecrets {\n%s\n}\n'
            % ('\n'.join(conns), '\n'.join(secrets)))


def _load():
    res = net.run(['swanctl', '--load-all'], check=False)
    if res.returncode:
        return ['IPsec: swanctl --load-all failed: %s' % ' '.join((res.stderr or res.stdout).split())[:160]]
    return []


def _daemon_settings(write):
    """-> True when the settings of the daemon changed. strongSwan must not route the networks of the tunnel
    itself: with 0.0.0.0/0 on both sides it would send everything into it. The routes are UniFi's."""
    try:
        with open(SETTINGS) as f:
            if f.read() == SETTINGS_TEXT:
                return False
    except OSError:
        pass
    write(SETTINGS, SETTINGS_TEXT)
    os.chmod(SETTINGS, 0o644)
    return True


def apply(links, state, log, write):
    """Hand the tunnels to strongSwan. -> non-fatal failures."""
    if not links:
        return remove(state, log)
    write(CONF, render(links))
    os.chmod(CONF, 0o600)
    changed = _daemon_settings(write)
    state['ipsec_settings'] = True
    running = not net.run(['systemctl', 'is-active', '--quiet', SERVICE], check=False).returncode
    if changed and running:  # the daemon reads its settings at start only
        net.run(['systemctl', 'restart', SERVICE], check=False)
        log('IPsec: %s restarted to read its settings' % SERVICE)
    if net.run(['systemctl', 'is-active', '--quiet', SERVICE], check=False).returncode:
        res = net.run(['systemctl', 'start', SERVICE], check=False)
        if res.returncode:
            return ['IPsec: %s did not start: %s' % (SERVICE, ' '.join((res.stderr or '').split())[:120])]
        state['ipsec_started'] = True
        log('IPsec: %s started' % SERVICE)
    state['ipsec'] = True
    return _load()


def remove(state, log):
    """Take the tunnels off strongSwan (the links go with the other ones). -> non-fatal failures."""
    failed = []
    if state.get('ipsec'):
        try:
            os.unlink(CONF)
        except FileNotFoundError:
            pass
        if not net.run(['systemctl', 'is-active', '--quiet', SERVICE], check=False).returncode:
            failed = _load()
        state['ipsec'] = False
    if state.pop('ipsec_settings', False):
        try:
            os.unlink(SETTINGS)
        except FileNotFoundError:
            pass
    if state.get('ipsec_started'):
        net.run(['systemctl', 'stop', SERVICE], check=False)
        state['ipsec_started'] = False
        log('IPsec: %s stopped' % SERVICE)
    return failed
