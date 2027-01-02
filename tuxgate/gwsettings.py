"""Gateway-wide settings of UniFi (gateway > Settings > Advanced): ARP cache timeout, connection tracking
timeouts, NTP servers.

Only what differs from UniFi's own defaults ("Normal", "Auto") is applied. A machine that does other things too
keeps its own kernel and time settings until a value is chosen in UniFi; a value that goes back to the default
gives the original one back (sysctl: net.reconcile, NTP: remove_ntp)."""
import ipaddress
import os
import re
import tempfile

from . import net
from .dns import HOST

ARP_NORMAL = 600  # system/arp/baseReachableTime, in seconds, when UniFi shows "Normal"
# firewall/settings/conntrackTimeouts: key -> (sysctl under net/netfilter, UniFi's default in seconds)
TIMEOUTS = {
    'icmp': ('nf_conntrack_icmp_timeout', 30),
    'other': ('nf_conntrack_generic_timeout', 600),
    'tcpClose': ('nf_conntrack_tcp_timeout_close', 10),
    'tcpCloseWait': ('nf_conntrack_tcp_timeout_close_wait', 60),
    'tcpEstablished': ('nf_conntrack_tcp_timeout_established', 7440),
    'tcpFinWait': ('nf_conntrack_tcp_timeout_fin_wait', 120),
    'tcpLastAck': ('nf_conntrack_tcp_timeout_last_ack', 30),
    'tcpSynRecv': ('nf_conntrack_tcp_timeout_syn_recv', 60),
    'tcpSynSent': ('nf_conntrack_tcp_timeout_syn_sent', 120),
    'tcpTimeWait': ('nf_conntrack_tcp_timeout_time_wait', 120),
    'udpOther': ('nf_conntrack_udp_timeout', 30),
    'udpStream': ('nf_conntrack_udp_timeout_stream', 180),
}
DEFAULT_NTP = ['0.ubnt.pool.ntp.org', '1.ubnt.pool.ntp.org', '2.ubnt.pool.ntp.org', '3.ubnt.pool.ntp.org']
TIMESYNCD_FILE = '/etc/systemd/timesyncd.conf.d/50-tuxgate.conf'
DEVICE = re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')


def _seconds(value, high):
    """An integer number of seconds between 1 and `high`, or None."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= high:
        return None
    return value


def sysctl(udapi, devs, warnings):
    """-> {sysctl key: value} for the ARP cache of `devs` and the connection tracking timeouts."""
    out = {}
    arp = ((udapi.get('system') or {}).get('arp') or {}).get('baseReachableTime')
    if arp is not None and arp != ARP_NORMAL:
        seconds = _seconds(arp, 86400)
        if seconds is None:
            warnings.append('ARP cache timeout %r is not a number of seconds between 1 and 86400: left alone' % (arp,))
        else:
            for dev in devs:
                if DEVICE.match(dev):
                    out['net/ipv4/neigh/%s/base_reachable_time_ms' % dev] = str(seconds * 1000)
    given = (udapi.get('firewall/settings') or {}).get('conntrackTimeouts') or {}
    for key, (name, default) in TIMEOUTS.items():
        if key in given and given[key] != default:
            seconds = _seconds(given[key], 31536000)
            if seconds is None:
                warnings.append('connection tracking timeout %s %r is not a number of seconds: left alone'
                                % (key, given[key]))
            else:
                out['net/netfilter/' + name] = str(seconds)
    return out


def _host(value):
    if not isinstance(value, str) or value.startswith('-'):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(HOST.fullmatch(value))


def ntp(udapi, warnings):
    """-> the NTP servers chosen in UniFi, or [] when it uses its default ones (or none usable)."""
    conf = (udapi.get('services') or {}).get('ntpClient') or {}
    servers = conf.get('ntpServers')
    if not conf.get('enabled', True):
        warnings.append('NTP is turned off in UniFi: the time service of the system is left alone')
        return []
    if not isinstance(servers, list) or not servers or servers == DEFAULT_NTP:
        return []
    if len(servers) > 8 or not all(_host(s) for s in servers):
        warnings.append('NTP servers not applied: a name or an address is not valid')
        return []
    return list(servers)


def _restart(log):
    res = net.run(['systemctl', 'restart', 'systemd-timesyncd'], check=False)
    if res.returncode:
        return ['systemd-timesyncd did not restart: %s' % (res.stderr or '').strip()[:120]]
    log('NTP servers: systemd-timesyncd restarted')
    return []


def apply_ntp(servers, state, log):
    """Give systemd-timesyncd the servers chosen in UniFi. -> non-fatal failures."""
    if not servers:
        return remove_ntp(state, log)
    if net.run(['systemctl', 'is-active', 'systemd-timesyncd'], check=False).returncode:
        return ['NTP servers chosen in UniFi are not applied: systemd-timesyncd is not the time service here']
    text = '[Time]\nNTP=%s\n' % ' '.join(servers)
    try:
        with open(TIMESYNCD_FILE) as f:
            same = f.read() == text
    except OSError:
        same = False
    if same:
        return []
    os.makedirs(os.path.dirname(TIMESYNCD_FILE), exist_ok=True)
    os.chmod(os.path.dirname(TIMESYNCD_FILE), 0o755)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(TIMESYNCD_FILE))
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.chmod(tmp, 0o644)  # the service runs with a restrictive umask; timesyncd runs as its own user
    os.replace(tmp, TIMESYNCD_FILE)
    state['ntp'] = True
    return _restart(log)


def remove_ntp(state, log):
    """Give the time service its own servers back, when tuxgate gave it others. -> non-fatal failures."""
    if not state.get('ntp'):
        return []
    state['ntp'] = False
    try:
        os.unlink(TIMESYNCD_FILE)
    except FileNotFoundError:
        return []
    return _restart(log)
