"""Switch ports: UniFi "switch" interfaces, as a VLAN-aware Linux bridge.

UniFi gives each port a native VLAN (pvid, untagged on the wire) and tagged VLANs (vid). The router reaches a VLAN
through an interface such as switch0.20, itself a member of the network's bridge. The switch bridge has no default
VLAN: a port that has just joined it forwards nothing until its own VLANs are set.

Anything unknown here refuses the whole configuration: guessing could join networks that must stay apart.
"""
import json

SWITCH_KEYS = {'ports', 'vlanEnabled'}
PORT_KEYS = {'enabled', 'interface', 'pvid', 'vid'}
FLAGS = {'PVID', 'Egress Untagged'}


def _vid(value, where):
    if type(value) is not int or not 1 <= value <= 4094:
        raise ValueError('%s: invalid VLAN %r' % (where, value))
    return value


def ports(interface, uid):
    """-> [(port id, {vid: True if native})] of the enabled ports of a "switch" interface."""
    sw = interface.get('switch') or {}
    unknown = sorted(set(sw) - SWITCH_KEYS)
    if unknown:
        raise ValueError('%s: unknown switch settings: %s' % (uid, ', '.join(unknown)))
    if sw.get('vlanEnabled') is not True:
        raise ValueError('%s: a switch without VLANs is not handled' % uid)
    if interface.get('addresses'):
        raise ValueError('%s: addresses on the switch itself are not handled' % uid)
    out, seen = [], set()
    for p in sw.get('ports') or []:
        port = str((p.get('interface') or {}).get('id'))
        where = '%s port %s' % (uid, port)
        unknown = sorted(set(p) - PORT_KEYS)
        if unknown:
            raise ValueError('%s: unknown port settings: %s' % (where, ', '.join(unknown)))
        if port in seen:
            raise ValueError('%s: listed twice' % where)
        seen.add(port)
        if p.get('enabled', True) is not True:
            continue
        vlans = {_vid(v, where): False for v in p.get('vid') or []}
        if p.get('pvid') is not None:  # without a native VLAN, untagged frames are dropped
            vlans[_vid(p['pvid'], where)] = True
        out.append((port, vlans))
    return out


def _set(run, dev, wanted, extra):
    res = run(['bridge', '-j', 'vlan', 'show', 'dev', dev])
    have = {v['vlan']: FLAGS & set(v.get('flags') or [])
            for entry in json.loads(res.stdout.strip() or '[]') if entry.get('ifname') == dev
            for v in entry.get('vlans') or []}
    want = {v: FLAGS if native else set() for v, native in wanted.items()}
    for v in sorted(have):  # remove before adding: never more VLANs than wanted
        if want.get(v) != have[v]:
            run(['bridge', 'vlan', 'del', 'dev', dev, 'vid', str(v)] + extra)
    for v in sorted(want):
        if want[v] != have.get(v):
            run(['bridge', 'vlan', 'add', 'dev', dev, 'vid', str(v)] +
                (['pvid', 'untagged'] if want[v] else []) + extra)


def set_vlans(run, link):
    """Apply the VLANs of each port, and those the router itself takes part in (always tagged)."""
    for dev in link['members']:
        _set(run, dev, link['vlans'][dev], [])
    _set(run, link['name'], {v: False for v in link['self']}, ['self'])
