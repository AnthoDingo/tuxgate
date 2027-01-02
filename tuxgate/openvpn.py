"""OpenVPN: vpn/openvpn/peers (site to site, static key) and vpn/openvpn/raws (client, an uploaded .ovpn file) ->
a persistent tun interface and a Debian openvpn-client@ / openvpn-server@ unit.

The uploaded file can run commands (up, down, plugin, script-security, ...) and the controller passes it on as it
is. It is therefore never copied: every line is parsed, checked against a list of allowed directives, and a new
file is written from the checked values. An unknown directive, or an argument that looks odd, closes that VPN.

Traffic only enters a client tunnel through UniFi's policy routes: whatever routes, DNS servers or default gateway
the file or the server asks for are ignored. OpenVPN server mode (user accounts, certificates) is not handled.
"""
import base64
import binascii
import hashlib
import ipaddress
import os
import re
import shlex

from . import net
from .dns import HOST

ID = re.compile(r'\d{1,4}')
PEER, CLIENT = 'tun', 'tunovpnc'  # interface names: the ones UniFi's firewall and routes use
ROOT = '/etc/openvpn'
CAPABILITY = 128  # "udapi_caps" bit the controller requires before it sends an OpenVPN client
SECTIONS = {'vpn/openvpn/peers': 8, 'vpn/openvpn/raws': 8}
MAX_CONFIG = 65536
STATIC_CIPHERS = {'AES-128-CBC', 'AES-192-CBC', 'AES-256-CBC'}  # a static key allows no authenticated cipher
CIPHERS = STATIC_CIPHERS | {'AES-128-GCM', 'AES-192-GCM', 'AES-256-GCM', 'CHACHA20-POLY1305'}
DIGESTS = {'SHA1', 'SHA256', 'SHA384', 'SHA512'}
PROTOCOLS = {'udp', 'udp4', 'udp6', 'tcp', 'tcp4', 'tcp6', 'tcp-client', 'tcp4-client', 'tcp6-client'}


def declare(payload):
    """Tell the controller this gateway runs OpenVPN: without this it sends neither section."""
    payload['udapi_caps'] = int(payload.get('udapi_caps') or 0) | CAPABILITY
    detail = (payload.get('udapi_version') or {}).get('versionDetail')
    if isinstance(detail, dict):
        detail.update(SECTIONS)


def _entries(udapi, key):
    entries = udapi.get(key)
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def names(udapi):
    """Linux names of the OpenVPN interfaces UniFi declares, active or not: the firewall may cite them."""
    out = {}
    for key, prefix in (('vpn/openvpn/peers', PEER), ('vpn/openvpn/raws', CLIENT)):
        for e in _entries(udapi, key):
            if ID.fullmatch(str(e.get('id'))) and e.get('mode', 'peer') == 'peer':
                out[prefix + str(e['id'])] = prefix + str(e['id'])
    return out


def _ip(value, what):
    ip = ipaddress.ip_address(str(value))
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
        raise ValueError('%s is not a usable IPv4 address' % what)
    return str(ip)


def _host(value, what):
    value = str(value)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if not HOST.fullmatch(value):
            raise ValueError('%s is not a host name or an address' % what)
    return value


def _port(value, what):
    if isinstance(value, bool) or not str(value).isdigit() or not 1 <= int(value) <= 65535:
        raise ValueError('%s is not a port' % what)
    return str(int(value))


HEADER = ['# Written by tuxgate from the UniFi configuration: do not edit']
COMMON = ['persist-key', 'persist-tun', 'script-security 1', 'verb 3']


def _static_key(value):
    text = str(value)
    if not re.fullmatch(r'[0-9a-fA-F]{512}', text):
        raise ValueError('the shared key is not 512 hexadecimal characters')
    return ['<secret>', '-----BEGIN OpenVPN Static key V1-----'] + \
        [text[i:i + 32] for i in range(0, 512, 32)] + ['-----END OpenVPN Static key V1-----', '</secret>']


def _peer(entry, name, warnings):
    """A site to site tunnel: both ends hold the same static key."""
    tunnel = entry['tunnel']
    local, remote = tunnel['localPeer'], tunnel['remotePeer']
    auth = entry.get('authentication') or []
    if len(auth) != 1 or auth[0].get('method') != 'sharedKey':
        raise ValueError('only a shared key is handled')
    if tunnel.get('protocol') != 'udp':
        raise ValueError('protocol %s not handled' % str(tunnel.get('protocol'))[:10])
    ciphers = tunnel.get('encryptionCiphers') or []
    if len(ciphers) != 1 or ciphers[0] not in STATIC_CIPHERS:
        raise ValueError('cipher not in the safe list (AES-CBC with a shared key)')
    mine = _ip(local.get('endpointIP'), 'local tunnel address')
    theirs = _ip(remote.get('endpointIP'), 'remote tunnel address')
    if mine == theirs:
        raise ValueError('both tunnel addresses are the same')
    lines = HEADER + ['dev ' + name, 'dev-type tun', 'proto udp4', 'lport ' + _port(local.get('port'), 'local port')]
    hosts = remote.get('hostsList') or []
    for h in hosts:
        lines.append('remote %s %s' % (_host(h.get('host'), 'remote address'), _port(h.get('port'), 'remote port')))
    if not hosts:
        lines.append('float')  # the other side calls, its address is not known
    lines += ['ifconfig %s %s' % (mine, theirs), 'cipher ' + ciphers[0], 'auth SHA1', 'ping 15', 'ping-restart 60',
              'resolv-retry infinite'] + COMMON + _static_key(auth[0].get('keyData'))
    nets = []
    for value in entry.get('remoteNetworks') or []:
        n = ipaddress.ip_network(str(value), strict=False)
        if n.version != 4 or n.prefixlen == 0:
            warnings.append('OpenVPN %s: remote network %s not handled, no route' % (name, n))
        else:
            nets.append(n)
    if entry.get('redirectGateway') or entry.get('routePull'):
        warnings.append('OpenVPN %s: pulled routes and default gateway are not handled on a site to site tunnel' % name)
    return {'client': False, 'conf': '\n'.join(lines) + '\n', 'auth': None, 'routes': nets}


# --- the uploaded client file -------------------------------------------------------------------------------

INLINE = ('ca', 'cert', 'key', 'extra-certs', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'pkcs12')
PEM = re.compile(r'-----(BEGIN|END) ([A-Za-z0-9 ]{1,60})-----')
BASE64 = re.compile(r'[A-Za-z0-9+/=]{1,200}')
NUMBER = re.compile(r'\d{1,10}')
WORDS = re.compile(r'[A-Za-z0-9_:+!.=-]{1,300}')  # cipher and TLS lists; no "@": "@SECLEVEL=0" weakens TLS
NAME = re.compile(r'[A-Za-z0-9 _.,=:@*/+-]{1,200}')  # a certificate subject, written back between quotes


def _one(allowed):
    def check(args):
        if len(args) != 1 or args[0] not in allowed:
            raise ValueError('value not handled')
        return args
    return check


def _match(pattern, low=1, high=1):
    def check(args):
        if not low <= len(args) <= high or not all(pattern.fullmatch(a) for a in args):
            raise ValueError('unexpected argument')
        return args
    return check


def _cipher_list(args):
    if len(args) != 1 or not all(c.upper().lstrip('?') in CIPHERS for c in args[0].split(':')):
        raise ValueError('cipher not in the safe list')
    return args


def _cipher(args):
    if len(args) != 1 or args[0].upper() not in CIPHERS:
        raise ValueError('cipher not in the safe list')
    return [args[0].upper()]


def _digest(args):
    if len(args) != 1 or args[0].upper() not in DIGESTS:
        raise ValueError('digest not in the safe list')
    return [args[0].upper()]


def _remote(args):
    if not 1 <= len(args) <= 3:
        raise ValueError('unexpected argument')
    out = [_host(args[0], 'remote address')]
    if len(args) > 1:
        out.append(_port(args[1], 'remote port'))
    if len(args) > 2:
        out += _one(PROTOCOLS)(args[2:])
    return out


def _x509(args):
    if not 1 <= len(args) <= 2 or not NAME.fullmatch(args[0]):
        raise ValueError('unexpected argument')
    return ['"%s"' % args[0]] + (_one({'subject', 'name', 'name-prefix'})(args[1:]) if len(args) > 1 else [])


FLAG = _match(NUMBER, 0, 0)
NUM = _match(NUMBER)
NUMS = _match(NUMBER, 1, 2)
ALLOWED = {
    'client': FLAG, 'tls-client': FLAG, 'pull': FLAG, 'nobind': FLAG, 'persist-key': FLAG, 'persist-tun': FLAG,
    'remote-random': FLAG, 'remote-random-hostname': FLAG, 'float': FLAG, 'ping-timer-rem': FLAG,
    'mute-replay-warnings': FLAG, 'auth-nocache': FLAG, 'disable-dco': FLAG, 'mtu-test': FLAG,
    'proto': _one(PROTOCOLS), 'remote': _remote, 'port': NUM, 'rport': NUM,
    'resolv-retry': _match(re.compile(r'\d{1,10}|infinite')), 'connect-retry': NUMS, 'connect-retry-max': NUM,
    'connect-timeout': NUM, 'server-poll-timeout': NUM,
    'cipher': _cipher, 'data-ciphers': _cipher_list, 'ncp-ciphers': _cipher_list, 'data-ciphers-fallback': _cipher,
    'auth': _digest, 'key-direction': _one({'0', '1'}),
    'remote-cert-tls': _one({'server'}), 'remote-cert-ku': _match(re.compile(r'[0-9a-fA-F]{1,4}'), 1, 8),
    'remote-cert-eku': _match(re.compile(r'[A-Za-z0-9 .-]{1,80}')), 'verify-x509-name': _x509,
    'tls-version-min': _one({'1.2', '1.3'}), 'tls-version-max': _one({'1.2', '1.3'}),
    'tls-cipher': _match(WORDS), 'tls-ciphersuites': _match(WORDS), 'tls-groups': _match(WORDS),
    'comp-lzo': _match(re.compile(r'no|yes|adaptive'), 0, 1), 'compress': _match(re.compile(r'[a-z0-9-]{1,20}'), 0, 1),
    'tun-mtu': NUM, 'tun-mtu-extra': NUM, 'link-mtu': NUM, 'mssfix': _match(re.compile(r'\d{1,5}|mtu|fixed'), 0, 2),
    'fragment': NUM, 'sndbuf': NUM, 'rcvbuf': NUM, 'mtu-disc': _one({'no', 'maybe', 'yes'}),
    'keepalive': _match(NUMBER, 2, 2), 'ping': NUM, 'ping-restart': NUM, 'ping-exit': NUM, 'reneg-sec': NUMS,
    'reneg-bytes': NUM, 'reneg-pkts': NUM, 'hand-window': NUM, 'tran-window': NUM, 'replay-window': NUMS,
    'explicit-exit-notify': _match(NUMBER, 0, 1),
}
# Accepted and left out of the new file: routing and DNS (UniFi's policy routes decide), and what has no effect here
DROPPED = {'dev-type', 'redirect-gateway', 'redirect-private', 'route', 'route-ipv6', 'route-delay', 'route-metric',
           'route-gateway', 'route-nopull', 'dhcp-option', 'block-outside-dns', 'register-dns', 'block-ipv6',
           'pull-filter', 'setenv', 'setenv-safe', 'verb', 'mute', 'user', 'group', 'auth-retry',
           'ignore-unknown-option', 'windows-driver', 'topology', 'ns-cert-type'}
# Nothing the file or the server says may change the routing or the DNS of the gateway
PULL = ['route-nopull', 'pull-filter ignore "redirect-gateway"', 'pull-filter ignore "ifconfig-ipv6"',
        'pull-filter ignore "route-ipv6"', 'pull-filter ignore "dns"', 'pull-filter ignore "block-outside-dns"']


def _words(line):
    """The words of one line, with quotes and escapes removed the way a shell does; comments left out."""
    try:
        words = shlex.split(line, comments=True)
    except ValueError:
        raise ValueError('a line has an unclosed quote')
    for i, w in enumerate(words):
        if w.startswith(';'):
            return words[:i]
    return words


def _inline(tag, body):
    """-> the checked lines of an inline block: PEM sections (or base64 for pkcs12) and nothing else."""
    out, inside = [], None
    for line in body:
        mark = PEM.fullmatch(line)
        if tag == 'pkcs12':
            if line and not BASE64.fullmatch(line):
                raise ValueError('unexpected text in <pkcs12>')
            out += [line] if line else []
        elif mark:
            begin = mark.group(1) == 'BEGIN'
            if begin != (inside is None) or (inside and mark.group(2) != inside):
                raise ValueError('unbalanced PEM markers in <%s>' % tag)
            inside = mark.group(2) if begin else None
            out.append(line)
        elif inside and line:
            if not BASE64.fullmatch(line):  # an encrypted key (Proc-Type headers) would wait for a passphrase
                raise ValueError('unexpected text in <%s> (encrypted keys are not handled)' % tag)
            out.append(line)
    if inside or not out:
        raise ValueError('incomplete <%s> block' % tag)
    return out


def sanitize(text, auth_file, name):
    """-> (the lines of a safe client file, True when it asks for a user name and password); ValueError otherwise."""
    out, blocks, block, body, asks = [], set(), None, [], False
    for raw in text.lstrip('\ufeff').replace('\r\n', '\n').split('\n'):
        if any(ord(c) < 32 and c != '\t' for c in raw):
            raise ValueError('control character in the file')
        line = raw.strip()
        if block:
            if line == '</%s>' % block:
                out += ['<%s>' % block] + _inline(block, body) + ['</%s>' % block]
                blocks.add(block)
                block, body = None, []
            else:
                body.append(line)
            continue
        if line.startswith('<'):
            block = line[1:-1]
            if not line.endswith('>') or block not in INLINE or block in blocks:
                raise ValueError('block %s not handled' % re.sub(r'[^A-Za-z0-9_<>/-]', '?', line[:30]))
            continue
        words = _words(line)
        if not words:
            continue
        key, args = words[0][2:] if words[0].startswith('--') else words[0], words[1:]
        if key == 'dev':
            if len(args) != 1 or not re.fullmatch(r'tun\d*|%s\d*' % CLIENT, args[0]):
                raise ValueError('only a routed (tun) tunnel is handled')
        elif key == 'auth-user-pass':  # a file name given here is never read: the credentials are UniFi's
            asks = True
        elif key in DROPPED:
            pass
        elif key in ALLOWED:
            try:
                out.append(' '.join([key] + ALLOWED[key](args)))
            except ValueError as e:
                raise ValueError('directive %s: %s' % (key, e))
        else:
            raise ValueError('directive %s is not allowed' % re.sub(r'[^A-Za-z0-9_-]', '?', key[:30]))
    if block:
        raise ValueError('unclosed <%s> block' % block)
    if not blocks & {'ca', 'pkcs12'}:
        raise ValueError('no <ca> block: certificates must be inside the file')
    directives = {x.split()[0] for x in out if not x.startswith(('<', '-'))}
    if 'remote' not in directives:
        raise ValueError('no remote server')
    head = HEADER + ['dev ' + name, 'dev-type tun'] + ([] if 'client' in directives else ['client'])
    tail = [] if 'nobind' in directives else ['nobind']
    tail += [x for x in COMMON if x not in out] + PULL + (['auth-user-pass ' + auth_file, 'auth-nocache'] if asks else [])
    return head + out + tail, asks


def _client(entry, name, warnings):
    try:
        raw = base64.b64decode(str(entry.get('configuration') or ''), validate=True)
        if not 0 < len(raw) <= MAX_CONFIG:
            raise ValueError('configuration file empty or too large')
        text = raw.decode('utf-8')
    except (binascii.Error, UnicodeError):
        raise ValueError('configuration file cannot be read')
    auth_file = '%s/client/tuxgate-%s.auth' % (ROOT, name)
    lines, asks = sanitize(text, auth_file, name)
    auth = None
    if asks:
        login = entry.get('authentication') or {}
        pair = (login.get('username'), login.get('password'))
        if not all(isinstance(v, str) and 0 < len(v) <= 256 and v.isprintable() for v in pair):
            raise ValueError('user name or password missing')
        auth = '%s\n%s\n' % pair
    checks = ('remote-cert-tls ', 'verify-x509-name ', 'remote-cert-ku ', 'remote-cert-eku ')
    if not any(x.startswith(checks) for x in lines):
        warnings.append('OpenVPN %s: the file does not check which server answers (add "remote-cert-tls server")'
                        % name)
    return {'client': True, 'conf': '\n'.join(lines) + '\n', 'auth': auth, 'routes': []}


def wanted(udapi, warnings):
    """-> the links of the enabled tunnels that can be applied."""
    out = []
    for key, prefix, build in (('vpn/openvpn/peers', PEER, _peer), ('vpn/openvpn/raws', CLIENT, _client)):
        for entry in _entries(udapi, key):
            if not entry.get('enabled', True):
                continue
            ident = str(entry.get('id'))
            if not ID.fullmatch(ident):
                warnings.append('OpenVPN: invalid identifier, VPN ignored')
                continue
            name = prefix + ident
            if entry.get('mode', 'peer') != 'peer':
                warnings.append('OpenVPN %s mode is not handled: no server is started'
                                % str(entry.get('mode'))[:10])
                continue
            try:
                link = build(entry, name, warnings)
            except (KeyError, TypeError, ValueError, AttributeError) as e:
                why = e.__class__.__name__ if isinstance(e, (KeyError, TypeError, AttributeError)) \
                    else ' '.join(str(e).split())[:100]
                warnings.append('OpenVPN %s: tunnel ignored, %s' % (name, why))
                continue
            link.update(name=name, kind='tun', addrs=[], addrs6=[],
                        clamp=(entry.get('tunnelMSSClamping') or {}).get('clampMSSToPMTU') is True)
            out.append(link)
    return out


def routes(links):
    """Routes to the networks of the other site (a client only gets UniFi's policy routes)."""
    return [[str(n), 'dev', x['name'], 'metric', '1'] for x in links if x['kind'] == 'tun' for n in x['routes']]


def _side(client):
    return 'client' if client else 'server'  # Debian's units: only openvpn-server@ keeps the local port


def _unit(name, client):
    return 'openvpn-%s@tuxgate-%s.service' % (_side(client), name)


def _files(name, client):
    base = '%s/%s/tuxgate-%s' % (ROOT, _side(client), name)
    return [base + '.conf', base + '.auth']


def _stop(name, client, log):
    net.run(['systemctl', 'stop', _unit(name, client)], check=False)
    for path in _files(name, client):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    log('OpenVPN: %s stopped' % name)


def prune(links, state, log):
    """Stop the tunnels that are gone, before their interfaces are deleted."""
    keep = {x['name']: x['client'] for x in links if x['kind'] == 'tun'}
    ours = state.get('openvpn', {})
    for name in [n for n, e in ours.items() if keep.get(n) != e['client']]:
        _stop(name, ours.pop(name)['client'], log)


def apply(links, state, log, write):
    """Write the files and (re)start what changed. -> non-fatal failures."""
    failed = []
    for x in links:
        if x['kind'] != 'tun':
            continue
        conf, auth = _files(x['name'], x['client'])
        if x['auth']:
            write(auth, x['auth'])
        write(conf, x['conf'])
        digest = hashlib.sha256(repr((x['conf'], x['auth'])).encode()).hexdigest()
        unit = _unit(x['name'], x['client'])
        ours = state.setdefault('openvpn', {})
        changed = ours.get(x['name'], {}).get('digest') != digest
        ours[x['name']] = {'client': x['client'], 'digest': digest}
        if changed or net.run(['systemctl', 'is-active', '--quiet', unit], check=False).returncode:
            # --no-block: a tunnel whose other end is away must not hold the configuration back
            res = net.run(['systemctl', 'restart', '--no-block', unit], check=False)
            if res.returncode:
                ours[x['name']]['digest'] = ''
                failed.append('OpenVPN %s: %s did not start: %s'
                              % (x['name'], unit, ' '.join((res.stderr or '').split())[:120]))
                continue
            log('OpenVPN: %s started' % x['name'])
    return failed


def remove(state, log):
    prune([], state, log)
