"""Runs the vendored emulator, adding what only tuxgate knows: the clients' traffic and the real port layout.

Started by tuxgate-inform.service from the emulator's directory; the vendored files are not modified.
"""
import functools
import json
import os
import time

import unifi_protocol
from collectors.linux import LinuxCollector
from tools import uptime

from . import dnsfilter, isp, openvpn, ports, presence, traffic, wanhealth
from .config import Config


def _lookup_allowed():
    try:
        return Config().isp_lookup
    except Exception as e:  # without a readable choice, nothing is sent outside
        print('provider lookup disabled: %s' % e)
        return False


def main():
    update = LinuxCollector.update
    providers = isp.Providers() if _lookup_allowed() else None
    speedtest_file = os.path.join(os.path.dirname(os.environ.get('UNIFI_GW_CONFIG', '')) or '/var/lib/tuxgate',
                                  'speedtest.json')

    def update_with_traffic(self):
        update(self)
        for step in (presence.keep_present, traffic.collect):
            try:
                step(self.data)
            except Exception as e:  # client details must never stop the inform loop
                print('%s failed: %s' % (step.__name__, e))
        result = self.data.get('speedtest') or {}
        for key in ('download', 'upload'):  # the emulator counts in Mi, UniFi shows Mbit/s
            result[key] = result.get(key, 0) * 1.048576

    LinuxCollector.update = update_with_traffic
    create, since = unifi_protocol.create_inform, int(time.time())
    measure = wanhealth.Cache()
    log = functools.partial(print, flush=True)  # the journal gets it at once, not when a buffer is full
    speedtest = isp.SpeedTest(speedtest_file, log)
    wans = []  # the gateway's ports, as of the last inform

    def create_with_traffic(config, dc):
        if config.get('gateway', 'speedtest_file', fallback='') != speedtest_file:
            config.set('gateway', 'speedtest_file', speedtest_file)  # the emulator's directory is read-only
        payload = json.loads(create(config, dc))
        if 'port_table' in payload:
            configured = json.loads(config.get('gateway', 'ports', fallback='[]'))
            ports.correct(payload, config.get('gateway', 'device', fallback=''),
                          {p['ifname']: p.get('realif') for p in configured})
            try:  # a failed measurement must never stop the inform
                wanhealth.add(payload, configured, measure, uptime)
            except Exception as e:
                print('wanhealth failed: %s' % e)
            wans[:] = configured
            dnsfilter.declare(payload)
            openvpn.declare(payload)
            try:
                isp.describe(payload, speedtest)
                if providers:
                    isp.add(payload, configured, providers, isp.default_devices(),
                            isp.wan_dns(config.get('provisioned', 'system_cfg', fallback='')))
            except Exception as e:
                log('internet line details failed: %s' % e)
        counters = dc.data.get('client_traffic')
        if counters:
            traffic.enrich(payload, counters, since, int(time.time()), dc.data.get('client_networks', []))
        return json.dumps(payload)

    unifi_protocol.create_inform = create_with_traffic  # before unifi_gateway imports it by name
    import unifi_gateway
    handle = unifi_gateway.UnifiGateway._handle_cmd

    def handle_cmd(self, response):
        if str(response.get('cmd', '')).startswith('speed-test'):
            log('Speed test asked: %s' % json.dumps({k: v for k, v in response.items() if k != 'key'})[:500])
            asked = str(response.get('source_interface') or response.get('interface_name') or '').split('!')[-1]
            found = isp.target(wans, isp.default_devices(), asked or None)
            if found:
                speedtest(*found)
            else:
                log('Speed test: no WAN to measure for %r' % asked[:20])
        else:
            handle(self, response)

    unifi_gateway.UnifiGateway._handle_cmd = handle_cmd
    unifi_gateway.main()


if __name__ == '__main__':
    main()
