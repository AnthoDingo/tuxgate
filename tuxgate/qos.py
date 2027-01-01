"""Smart Queues (the "qos" section), as a UniFi gateway applies them: htb capped at the configured rate with fq_codel.

Upload is shaped on the WAN itself. Download cannot be shaped where it arrives: the WAN's incoming traffic is
redirected to an "ifb" device and shaped there. Rates are in kbit/s. Only traffic queues are changed on the WAN,
which the system still owns; `restore` removes them.
"""
from . import net

KEYS = {'enabled', 'connectivity', 'defaultQoSIPQueue'}
LINK_KEYS = {'interfaceID', 'downloadSpeed', 'uploadSpeed'}


def _rate(value):
    if value is None:
        return None
    if type(value) is not int or not 64 <= value <= 100_000_000:
        raise ValueError('invalid rate %r' % str(value)[:20])
    return value


def wanted(udapi, ifmap, warnings):
    """-> {WAN device: [download, upload]} in kbit/s, None for a direction left alone."""
    qos = udapi.get('qos/ip') or udapi.get('qos') or {}  # Network 11 sends "qos/ip"
    if qos.get('queues') or (qos.get('fw') or {}).get('queues'):
        warnings.append('QoS: traffic priority queues are not handled')
    conf = qos.get('global') or {}
    if not conf.get('enabled'):
        return {}
    out = {}
    try:
        if set(conf) - KEYS:
            raise ValueError('unknown settings: %s' % ', '.join(sorted(set(conf) - KEYS)))
        # the queue of the traffic no rule picks: the whole line, already shaped by the rates of the link
        if set(conf.get('defaultQoSIPQueue') or {}) - (LINK_KEYS - {'interfaceID'}):
            raise ValueError('unknown settings of the default queue')
        links = conf.get('connectivity') or []
        for link in [links] if isinstance(links, dict) else links:  # Network 11 sends one link on its own
            if set(link) - LINK_KEYS:
                raise ValueError('unknown settings: %s' % ', '.join(sorted(set(link) - LINK_KEYS)))
            rates = [_rate(link.get('downloadSpeed')), _rate(link.get('uploadSpeed'))]
            if rates == [None, None]:
                continue  # a WAN without Smart Queues
            try:
                out[ifmap(str(link.get('interfaceID')))] = rates
            except KeyError:
                warnings.append('Smart Queues: unknown interface %r, not shaped' % str(link.get('interfaceID'))[:30])
    except (ValueError, TypeError, AttributeError) as e:
        warnings.append('Smart Queues: %s, not applied' % e)
        return {}
    return out


def _ifb(dev):
    return ('ifb' + dev)[:15]


def _tc(*args, check=True):
    return net.run(['tc'] + list(args), check=check)


def _shape(dev, rate):
    _tc('qdisc', 'del', 'dev', dev, 'root', check=False)
    _tc('qdisc', 'add', 'dev', dev, 'root', 'handle', '1:', 'htb', 'default', '1')
    _tc('class', 'add', 'dev', dev, 'parent', '1:', 'classid', '1:1', 'htb', 'rate', '%dkbit' % rate,
        'ceil', '%dkbit' % rate)
    _tc('qdisc', 'add', 'dev', dev, 'parent', '1:1', 'handle', '2:', 'fq_codel')


def _present(dev, down, up):
    """Still in place? A WAN that was recreated (reconnection) has lost its queues."""
    have = _tc('qdisc', 'show', 'dev', dev, check=False).stdout
    if up and 'htb 1:' not in have:
        return False
    return not down or ('ingress ffff:' in have and 'htb 1:' in _tc('qdisc', 'show', 'dev', _ifb(dev),
                                                                     check=False).stdout)


def _clear(dev, down, up):
    if up:
        _tc('qdisc', 'del', 'dev', dev, 'root', check=False)
    if down:
        _tc('qdisc', 'del', 'dev', dev, 'ingress', check=False)
        net.run(['ip', 'link', 'del', _ifb(dev)], check=False)


def apply(wanted, state, log):
    """Install, update or remove the queues. `state['qos']` records what is ours. -> non-fatal failures."""
    have, failed = state.setdefault('qos', {}), []
    for dev in [d for d in have if have[d] != wanted.get(d)]:
        _clear(dev, *have.pop(dev))
    for dev, (down, up) in wanted.items():
        if dev in have and _present(dev, down, up):
            continue
        have[dev] = [down, up]  # recorded first: a partial setup is removed too
        try:
            if up:
                _shape(dev, up)
            if down:
                ifb = _ifb(dev)
                net.run(['ip', 'link', 'add', ifb, 'type', 'ifb'], check=False)
                net.run(['ip', 'link', 'set', ifb, 'up'])
                _shape(ifb, down)
                _tc('qdisc', 'del', 'dev', dev, 'ingress', check=False)
                _tc('qdisc', 'add', 'dev', dev, 'handle', 'ffff:', 'ingress')
                _tc('filter', 'add', 'dev', dev, 'parent', 'ffff:', 'protocol', 'all', 'matchall',
                    'action', 'mirred', 'egress', 'redirect', 'dev', ifb)
            log('Smart Queues on %s: download %s, upload %s kbit/s' % (dev, down or '-', up or '-'))
        except net.NetError as e:
            _clear(dev, *have.pop(dev))  # never a half-shaped WAN
            failed.append('Smart Queues on %s: %s' % (dev, e))
    return failed
