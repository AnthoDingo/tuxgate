"""Which of the emulator's hosts are really there.

The emulator lists every host holding a DHCP lease, so a machine that is switched off stays "online" in UniFi until
its lease expires. Here a host is kept only while it answers on the link: an empty datagram makes the kernel check it
(ARP), and an address left without an answer is dropped.
"""
import socket

from . import net

# neighbour states in which the host answered, or is being checked after having answered
HERE = {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT', 'NOARP'}


def _probe(addresses):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for address in addresses:
            try:
                sock.sendto(b'', (address, 9))  # discard port
            except OSError:
                pass


def _here():
    """-> IPv4 addresses that answer, or None when the neighbour table cannot be read."""
    res = net.run(['ip', '-4', 'neigh', 'show'], check=False)
    if res.returncode:
        return None
    return {line.split()[0] for line in res.stdout.splitlines() if line.split() and line.split()[-1] in HERE}


def keep_present(data):
    """Remove from the collector's host tables the hosts that no longer answer."""
    tables = [data] + list(data.get('networks', []))
    _probe({h['ip'] for t in tables for h in t.get('host_table', [])})
    here = _here()
    if here is None:
        return
    for table in tables:
        if 'host_table' in table:
            table['host_table'] = [h for h in table['host_table'] if h['ip'] in here]
