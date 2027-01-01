"""Port table of the emulated gateway, as the controller expects it from the real hardware.

The controller identifies ports by their index, and the emulator numbers only the configured ones 1, 2, 3: on a
Gateway Fiber, WAN1 (eth4) and WAN2 (eth5) were then taken for LAN ports and WAN2 could not be set up.
"""
import os

SYS_NET = '/sys/class/net'
WAN_REASSIGNMENT = 1 << 21  # usg_caps bit: without it the Internet page offers no port for a WAN
ANY_PORT_REMAP = 1 << 17  # usg2_caps bit: without it saving a WAN on another port is refused
COUNTRY_FILTERING = 1 << 6  # usg_caps bit: without it the controller never sends its country filtering
FIBER_MEDIA = ('2.5GE',) * 4 + ('10GE', 'SFP+', 'SFP+')  # eth0 .. eth6 of a UXG-Fiber, indexed 1 .. 7


def _unplugged(interface):
    try:
        with open(os.path.join(SYS_NET, interface, 'operstate')) as f:
            return f.read().strip() in ('down', 'lowerlayerdown', 'notpresent')
    except OSError:
        return False  # simulation: the interface is not on this machine


def correct(payload, device, interfaces):
    """Fix the ports and capabilities of an inform in place. `interfaces`: {emulated port: Linux interface}."""
    payload['usg_caps'] = payload.get('usg_caps', 0) | COUNTRY_FILTERING
    table = payload['port_table']
    for port in table:
        real = interfaces.get(port['ifname'])
        if real and _unplugged(real):
            port['up'] = False
    if device != 'UXGA6AA':  # the Gateway Lite has two ports, already numbered like the hardware
        return
    payload['usg_caps'] = payload.get('usg_caps', 0) | WAN_REASSIGNMENT
    payload['usg2_caps'] = payload.get('usg2_caps', 0) | ANY_PORT_REMAP
    configured = {port['ifname']: port for port in table}
    ports = []
    for index, media in enumerate(FIBER_MEDIA):
        name = 'eth%d' % index
        port = configured.pop(name, None) or {
            'name': name, 'ifname': name, 'media': media, 'speed': 0, 'full_duplex': False, 'up': False,
            'enable': True, 'is_uplink': False, 'mac': '00:00:00:00:00:00'}
        port['port_idx'] = index + 1
        ports.append(port)
    table[:] = ports + list(configured.values())
