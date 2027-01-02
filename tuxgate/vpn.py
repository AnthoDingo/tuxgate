"""VPN WireGuard : vpn/wireguard/servers et vpn/wireguard/clients -> interfaces wgsrvN et wgcltN.

Les clés privées ne passent jamais en argument de commande (visibles par ps) : la configuration
est envoyée à « wg syncconf » par l'entrée standard. Un VPN dont les données sont invalides est
ignoré avec un avertissement : il reste fermé, sans empêcher le reste de la configuration.
"""
import ipaddress
import re

from .dns import HOST

KEY = re.compile(r'[A-Za-z0-9+/]{43}=')
ID = re.compile(r'\d{1,4}')
KINDS = (('servers', 'wgsrv'), ('clients', 'wgclt'))
# Sections VPN qu'on ne sait pas appliquer : signalées seulement si elles sont actives
UNMANAGED = (('vpn/openvpn/peers', 'OpenVPN'),
             ('vpn/openvpn/raws', 'OpenVPN'), ('vpn/wireguard/site-to-sites', 'WireGuard site à site'))
HANDLED = {'vpn/wireguard/servers', 'vpn/wireguard/clients', 'vpn/teleport', 'vpn/ipsec',
           'vpn/ipsec/site-to-site'} | {k for k, _ in UNMANAGED}  # IPsec site to site: see ipsec.py


def names(udapi):
    """Noms Linux de tous les VPN WireGuard déclarés, actifs ou non : le pare-feu peut les citer."""
    out = {}
    for section, prefix in KINDS:
        for s in udapi.get('vpn/wireguard/' + section) or []:
            if ID.fullmatch(str(s.get('id'))):
                out[prefix + str(s['id'])] = prefix + str(s['id'])
    return out


def _key(value, what):
    value = str(value)
    if not KEY.fullmatch(value):
        raise ValueError('%s invalide' % what)
    return value


def _port(value, what):
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError('%s invalide' % what)
    return port


def _endpoint(peer):
    if not peer.get('address'):
        return None
    addr, port = str(peer['address']), _port(peer.get('port', 51820), 'port distant')
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        if not HOST.fullmatch(addr):
            raise ValueError('adresse distante invalide')
        return '%s:%d' % (addr, port)
    return '%s:%d' % (('[%s]' % ip) if ip.version == 6 else ip, port)


def _build(name, prefix, vpn, warnings):
    """-> lien décrivant l'interface, ou lève ValueError/KeyError/TypeError si les données sont invalides."""
    client = prefix == 'wgclt'
    addrs = []
    for a in vpn.get('interfaceIPs') or []:
        ip = ipaddress.ip_interface(str(a))
        if ip.version == 4:
            addrs.append(str(ip))
        else:
            warnings.append('%s : adresse IPv6 non gérée' % name)
    lines = ['[Interface]', 'PrivateKey = ' + _key(vpn.get('privateKey'), 'clé privée')]
    port = None
    if not client:
        port = _port(vpn['port'], 'port')
        lines.append('ListenPort = %d' % port)
    allowed = []
    peers = vpn.get('remotePeers') or []
    for p in peers:
        lines += ['', '[Peer]', 'PublicKey = ' + _key(p.get('publicKey'), 'clé publique')]
        if p.get('preSharedKey'):
            lines.append('PresharedKey = ' + _key(p['preSharedKey'], 'clé partagée'))
        nets = [ipaddress.ip_network(str(x), strict=False) for x in p.get('allowedIPs') or []]
        if any(n.version == 6 for n in nets):
            warnings.append('%s : AllowedIPs IPv6 non gérées' % name)
        nets = [n for n in nets if n.version == 4]
        allowed += nets  # un 0.0.0.0/0 n'est routé que par le routage par politique (voir pbr.py)
        lines.append('AllowedIPs = ' + ', '.join(str(n) for n in nets))
        endpoint = _endpoint(p)
        if endpoint:
            lines.append('Endpoint = ' + endpoint)
        if p.get('persistentKeepAlive'):
            lines.append('PersistentKeepalive = %d' % _port(p['persistentKeepAlive'], 'keepalive'))
    return {'name': name, 'kind': 'wireguard', 'addrs': addrs, 'conf': '\n'.join(lines) + '\n',
            'allowed': allowed, 'port': port, 'peers': len(peers), 'client': client,
            'clamp': (vpn.get('tunnelMSSClamping') or {}).get('clampMSSToPMTU') is True}


def wanted(udapi, warnings):
    """-> liste de liens WireGuard actifs. Les clients n'ont pas de port d'écoute ; leur échec n'est pas fatal."""
    out = []
    for section, prefix in KINDS:
        for vpn in udapi.get('vpn/wireguard/' + section) or []:
            ident = str(vpn.get('id'))
            if not ID.fullmatch(ident):
                warnings.append('VPN WireGuard : identifiant invalide, ignoré')
                continue
            name = prefix + ident
            if not vpn.get('enabled', True):
                continue
            try:
                out.append(_build(name, prefix, vpn, warnings))
            except (KeyError, TypeError, ValueError) as e:
                why = e.__class__.__name__ if isinstance(e, (KeyError, TypeError)) else ' '.join(str(e).split())[:80]
                warnings.append('%s : VPN ignoré, données invalides (%s)' % (name, why))
    return out


def routes(links):
    """Routes vers les réseaux joignables par les pairs, hors réseau de l'interface et hors route par défaut."""
    out, seen = [], set()
    for link in links:
        if link['kind'] != 'wireguard':
            continue
        own = [ipaddress.ip_interface(a).network for a in link['addrs']]
        for n in link['allowed']:
            if n.prefixlen == 0 or any(n.subnet_of(o) for o in own) or (link['name'], n) in seen:
                continue
            seen.add((link['name'], n))
            out.append([str(n), 'dev', link['name'], 'metric', '1'])
    return out


def unmanaged(udapi):
    out = []
    for key, label in UNMANAGED:
        entries = udapi.get(key) or []
        if isinstance(entries, list) and any(isinstance(e, dict) and e.get('enabled', True) for e in entries):
            out.append('%s activé dans UniFi mais non géré' % label)
    if (udapi.get('vpn/teleport') or {}).get('enabled'):
        out.append('Teleport activé dans UniFi mais non géré (il passe par le cloud Ubiquiti)')
    return list(dict.fromkeys(out))
