"""Internet traffic of each client, for the controller (usage per device, "Show Internet Traffic" in the topology).

nftables counts the forwarded packets per local IPv4 address; the inform service turns that into counters per MAC.
Applications are not identified: that takes Ubiquiti's DPI engine.
"""
import ipaddress
import json

TABLE = 'tuxgate'
UNKNOWN_APP, UNKNOWN_CATEGORY = 65535, 255  # UniFi's "unknown" application: nothing is identified


def rules(wans):
    """Sets and chain of the `inet tuxgate` table. The chain runs after the filter: only accepted packets count."""
    names = '{ %s }' % ', '.join('"%s"' % w for w in sorted(wans))
    return ['  set acct_%s { type ipv4_addr; size 8192; flags dynamic; }' % way for way in ('tx', 'rx')] + [
        '  chain accounting {',
        '    type filter hook forward priority filter + 10; policy accept;',
        '    oifname %s iifname != %s update @acct_tx { ip saddr counter }' % (names, names),
        '    iifname %s oifname != %s update @acct_rx { ip daddr counter }' % (names, names),
        '  }']


def _counters(way):
    """-> {address: (bytes, packets)} of one set, or None when it does not exist (simulation mode)."""
    from . import net  # not at the top: firewall imports this module, and net leads back to firewall
    res = net.run(['nft', '-j', 'list', 'set', 'inet', TABLE, 'acct_' + way], check=False)
    if res.returncode:
        return None
    out = {}
    for item in json.loads(res.stdout)['nftables']:
        for elem in item.get('set', {}).get('elem', []):
            entry = elem['elem']
            out[entry['val']] = (entry['counter']['bytes'], entry['counter']['packets'])
    return out


def _networks(addresses):
    """-> [{'name', 'mac', 'address'}] of the local networks holding at least one of these addresses."""
    from . import net  # not at the top: firewall imports this module, and net leads back to firewall
    res = net.run(['ip', '-j', '-4', 'addr', 'show'], check=False)
    if res.returncode:
        return []
    clients, out = [ipaddress.ip_address(a) for a in addresses], []
    for link in json.loads(res.stdout):
        for addr in link.get('addr_info', []):
            interface = ipaddress.ip_interface('%s/%s' % (addr['local'], addr['prefixlen']))
            if any(c in interface.network for c in clients):
                out.append({'name': link['ifname'], 'mac': link.get('address', ''), 'address': str(interface)})
    return out


def collect(data):
    """Set data['client_traffic'] = {MAC: {'rx', 'tx', 'rx_packets', 'tx_packets'}} (seen from the client) for the
    hosts of the collector, and data['client_networks'] to the local networks they are on."""
    data.pop('client_traffic', None)
    received, sent = _counters('rx'), _counters('tx')
    if received is None or sent is None:
        return
    hosts = list(data.get('host_table', []))
    for network in data.get('networks', []):
        hosts += network.get('host_table', [])
    traffic = {}
    for mac, ip in {(h['mac'], h['ip']) for h in hosts}:
        entry = traffic.setdefault(mac, {'rx': 0, 'tx': 0, 'rx_packets': 0, 'tx_packets': 0})
        for way, counters in (('rx', received), ('tx', sent)):
            size, packets = counters.get(ip, (0, 0))
            entry[way] += size
            entry[way + '_packets'] += packets
    data['client_traffic'] = traffic
    data['client_networks'] = _networks({h['ip'] for h in hosts})


def enrich(payload, traffic, since, now, networks=()):
    """Add to an inform what a UniFi gateway also sends about its clients: the fields of each entry of the client
    table, "dpi_stats", their traffic per application (all of it under the unknown one), and the client table of each
    LAN in "network_table": without it the controller sees switch clients only and computes no rate for them."""
    stats, clients = [], []
    for port in payload.get('port_table', []):
        for client in port.get('mac_table', []):
            counters = traffic.get(client['mac'])
            if not counters:
                continue
            # a growing age: the controller needs it to turn the counters into a rate
            client.update(authorized=True, lastReachable=0, age=now - since, uptime=now - since,
                          rx_packets=counters['rx_packets'],
                          tx_packets=counters['tx_packets'])
            clients.append(client)
            if not counters['rx'] and not counters['tx']:
                continue
            usage = {'rxBytes': counters['rx'], 'rxPackets': counters['rx_packets'],
                     'txBytes': counters['tx'], 'txPackets': counters['tx_packets']}
            stats.append({'mac': client['mac'], 'ip': client['ip'], 'initialized': since, 'updated': now,
                          'stats': [dict(usage, app=UNKNOWN_APP, cat=UNKNOWN_CATEGORY, countries=[],
                                         initialized=since, updated=now)]})
    if stats:
        payload['dpi_stats'] = stats
    for network in networks:
        subnet = ipaddress.ip_interface(network['address']).network
        hosts = [dict(c, rx_bytes=traffic[c['mac']]['rx'], tx_bytes=traffic[c['mac']]['tx'])
                 for c in clients if ipaddress.ip_address(c['ip']) in subnet]
        if hosts:
            payload.setdefault('network_table', []).append(dict(
                network, addresses=[network['address']], up='true', l1up='true', host_table=hosts, stats={}))
    return payload
