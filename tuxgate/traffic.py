"""Internet traffic of each client, for the controller (usage per device, "Show Internet Traffic" in the topology).

nftables counts the forwarded packets per local IPv4 address; the inform service turns that into counters per MAC.
Applications are not identified: that takes Ubiquiti's DPI engine.
"""
import json

from . import net

TABLE = 'tuxgate'


def rules(wans):
    """Sets and chain of the `inet tuxgate` table. The chain runs after the filter: only accepted packets count."""
    names = '{ %s }' % ', '.join('"%s"' % w for w in sorted(wans))
    return ['  set acct_%s { type ipv4_addr; size 8192; flags dynamic; }' % way for way in ('tx', 'rx')] + [
        '  chain accounting {',
        '    type filter hook forward priority filter + 10; policy accept;',
        '    oifname %s iifname != %s update @acct_tx { ip saddr counter }' % (names, names),
        '    iifname %s oifname != %s update @acct_rx { ip daddr counter }' % (names, names),
        '  }']


def _bytes(way):
    """-> {address: bytes} of one set, or None when it does not exist (simulation mode)."""
    res = net.run(['nft', '-j', 'list', 'set', 'inet', TABLE, 'acct_' + way], check=False)
    if res.returncode:
        return None
    out = {}
    for item in json.loads(res.stdout)['nftables']:
        for elem in item.get('set', {}).get('elem', []):
            entry = elem['elem']
            out[entry['val']] = entry['counter']['bytes']
    return out


def collect(data):
    """Set data['client_traffic'] = {MAC: {'rx', 'tx'}} (seen from the client) for the hosts of the collector."""
    data.pop('client_traffic', None)
    received, sent = _bytes('rx'), _bytes('tx')
    if received is None or sent is None:
        return
    hosts = list(data.get('host_table', []))
    for network in data.get('networks', []):
        hosts += network.get('host_table', [])
    traffic = {}
    for mac, ip in {(h['mac'], h['ip']) for h in hosts}:
        entry = traffic.setdefault(mac, {'rx': 0, 'tx': 0})
        entry['rx'] += received.get(ip, 0)
        entry['tx'] += sent.get(ip, 0)
    data['client_traffic'] = traffic
