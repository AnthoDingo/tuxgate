"""Runs the vendored emulator, adding what only tuxgate knows: the clients' traffic and the real port layout.

Started by tuxgate-inform.service from the emulator's directory; the vendored files are not modified.
"""
import json
import time

import unifi_protocol
from collectors.linux import LinuxCollector
from tools import uptime

from . import ports, presence, traffic, wanhealth


def main():
    update = LinuxCollector.update

    def update_with_traffic(self):
        update(self)
        for step in (presence.keep_present, traffic.collect):
            try:
                step(self.data)
            except Exception as e:  # client details must never stop the inform loop
                print('%s failed: %s' % (step.__name__, e))

    LinuxCollector.update = update_with_traffic
    create, since = unifi_protocol.create_inform, int(time.time())
    measure = wanhealth.Cache()

    def create_with_traffic(config, dc):
        payload = json.loads(create(config, dc))
        if 'port_table' in payload:
            configured = json.loads(config.get('gateway', 'ports', fallback='[]'))
            ports.correct(payload, config.get('gateway', 'device', fallback=''),
                          {p['ifname']: p.get('realif') for p in configured})
            try:  # a failed measurement must never stop the inform
                wanhealth.add(payload, configured, measure, uptime)
            except Exception as e:
                print('wanhealth failed: %s' % e)
        counters = dc.data.get('client_traffic')
        if counters:
            traffic.enrich(payload, counters, since, int(time.time()), dc.data.get('client_networks', []))
        return json.dumps(payload)

    unifi_protocol.create_inform = create_with_traffic  # before unifi_gateway imports it by name
    import unifi_gateway
    unifi_gateway.main()


if __name__ == '__main__':
    main()
