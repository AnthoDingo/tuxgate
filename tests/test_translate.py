"""Traduction d'une configuration réelle (UniFi Network 10.6.111), sans toucher au réseau."""
import base64
import datetime
import gzip
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from ipaddress import ip_network
from unittest import mock

from tuxgate import categories, cli, coexist, dnsfilter, engine, firewall, geoip, gwsettings, ids, ipsec, isp, lan, net, openvpn, pd, ports, presence, qos, safesearch, switch, traffic, wan, wanhealth, wanif
from tuxgate import config as tg_config

FIXTURE = os.path.join(os.path.dirname(__file__), 'fixtures', 'network-10.6.111.json')
RECENT = os.path.join(os.path.dirname(__file__), 'fixtures', 'network-11.1.69.json')
LIVE = net.live  # la vraie fonction : Base.setUp la remplace pendant les tests


def config(**kw):
    base = dict(ports={'eth0': 'lan0', 'eth1': 'wan0'}, wan='eth1', always_allow=[], guest_authorized='none',
                guest_restricted=[ip_network('10.0.0.0/8')], path_in_state=lambda n: '/var/lib/x/' + n)
    base.update(kw)
    return types.SimpleNamespace(**base)


class Base(unittest.TestCase):
    def setUp(self):
        with open(FIXTURE) as f:
            self.d = json.load(f)
        self.u = self.d['udapi']
        p = mock.patch.object(net, 'live', return_value={'wan0': {'v4': ['203.0.113.2/24'], 'v6': []}})
        p.start()
        self.addCleanup(p.stop)

    def plan(self, **kw):
        return engine.Plan(json.dumps(self.d), config(**kw))

    def chain(self, name):
        return next(c for c in self.u['firewall/filter'] if c['config']['name'] == name)

    def add(self, chain='LAN_IN', **rule):
        self.chain(chain)['rules'].insert(0, dict({'id': 1, 'target': 'DROP', 'ipVersion': 'v4only',
                                                  'description': 'TEST'}, **rule))

    def line(self, plan):
        return [x.strip() for x in plan.nft.splitlines() if 'comment "TEST"' in x]


class Network(Base):
    def test_links(self):
        links = {x['name']: x for x in self.plan().links}
        self.assertEqual(set(links), {'lan0.20', 'lan0.30', 'br0', 'br20', 'br30'})
        self.assertEqual(links['br20']['members'], ['lan0.20'])
        self.assertEqual(links['br20']['addrs'], ['192.168.20.1/24'])

    def test_routes(self):
        self.assertEqual(self.plan().routes, [['10.50.0.0/16', 'via', '192.168.1.60', 'metric', '1'],
                                              ['blackhole', '10.66.0.0/16', 'metric', '5']])

    def test_long_vlan_name_fits(self):
        links = self.plan(ports={'eth0': 'enx001122334455', 'eth1': 'wan0'}).links
        self.assertTrue(all(len(x['name']) <= 15 for x in links))

    def test_wan_never_touched(self):
        self.assertNotIn('wan0', [x['name'] for x in self.plan().links])


class Switch(Base):
    """The shape a real UniFi Cloud Gateway Fiber sends for its switch ports."""

    PORTS = {'eth0': 'lan0', 'eth1': 'wan0', 'eth2': 'lan2'}

    def switch(self, *ports, **settings):
        self.u['interfaces'] = [i for i in self.u['interfaces']
                                if i['identification']['id'] not in ('eth0', 'eth0.20', 'eth0.30', 'br0')]
        self.u['interfaces'] += [
            {'identification': {'id': 'br0', 'type': 'bridge'}, 'bridge': {'interfaces': [{'id': 'switch0.1'}]},
             'addresses': [{'type': 'static', 'cidr': '192.168.1.1/24', 'version': 'v4'}]},
            *[{'identification': {'id': 'switch0.%d' % v, 'type': 'vlan'},
               'vlan': {'id': v, 'interface': {'id': 'switch0'}}} for v in (1, 20, 30)],
            {'identification': {'id': 'switch0', 'type': 'switch'},
             'switch': dict({'vlanEnabled': True, 'ports': list(ports)}, **settings)}]
        for v in (20, 30):
            br = next(i for i in self.u['interfaces'] if i['identification']['id'] == 'br%d' % v)
            br['bridge']['interfaces'] = [{'id': 'switch0.%d' % v}]

    @staticmethod
    def port(name, pvid=1, vid=(), **kw):
        return dict({'enabled': True, 'interface': {'id': name}, 'pvid': pvid, 'vid': list(vid)}, **kw)

    def test_trunk_and_access(self):
        self.switch(self.port('eth0', 1, [20, 30]), self.port('eth2', 20))
        plan = self.plan(ports=self.PORTS)
        links = {x['name']: x for x in plan.links}
        self.assertEqual(plan.links[0]['name'], 'switch0')  # before the VLAN interfaces built on it
        self.assertEqual(links['switch0']['vlans'], {'lan0': {1: True, 20: False, 30: False}, 'lan2': {20: True}})
        self.assertEqual(links['switch0']['self'], [1, 20, 30])
        self.assertEqual(links['switch0.20']['parent'], 'switch0')
        self.assertEqual(links['br20']['members'], ['switch0.20'])
        self.assertIn('lan2 (20 untagged)', plan.describe())

    def test_disabled_and_unmapped_ports_get_nothing(self):
        self.switch(self.port('eth0'), self.port('eth2', enabled=False), self.port('eth3'))
        plan = self.plan(ports=self.PORTS)
        self.assertEqual(plan.links[0]['members'], ['lan0'])
        self.assertTrue(any('port eth3 has no interface' in w for w in plan.warnings))

    def test_doubt_refuses_the_configuration(self):
        bad = [([self.port('eth0', isolated=True)], {}), ([self.port('eth0', 5000)], {}),
               ([self.port('eth0', vid=['20'])], {}), ([self.port('eth0'), self.port('eth0', 20)], {}),
               ([self.port('eth0')], {'vlanEnabled': False}), ([self.port('eth0')], {'mirror': 'eth2'}),
               ([self.port('eth1')], {})]  # the WAN
        for ports, settings in bad:
            with self.subTest(ports=ports, settings=settings):
                self.setUp()
                self.switch(*ports, **settings)
                with self.assertRaises(engine.ERRORS):
                    self.plan(ports=self.PORTS)

    def test_vlans_are_removed_before_being_added(self):
        calls = []

        def run(cmd):
            calls.append(' '.join(cmd))
            have = [{'ifname': cmd[-1], 'vlans': [{'vlan': 1, 'flags': ['PVID', 'Egress Untagged']}, {'vlan': 99}]}]
            return types.SimpleNamespace(stdout=json.dumps(have) if cmd[1] == '-j' else '')

        switch.set_vlans(run, {'name': 'switch0', 'members': ['lan0'], 'vlans': {'lan0': {1: False}}, 'self': [99]})
        self.assertEqual([c for c in calls if ' -j ' not in c], [
            'bridge vlan del dev lan0 vid 1', 'bridge vlan del dev lan0 vid 99', 'bridge vlan add dev lan0 vid 1',
            'bridge vlan del dev switch0 vid 1 self'])


class GeoIp(Base):
    """The shape a real UniFi gateway sends for country filtering (documentation addresses, made-up codes)."""

    CSV = ('203.0.113.0,203.0.113.255,ZZ\n198.51.100.7,198.51.100.7,ZY\n2001:db8::,2001:db8::ffff,ZZ\n'
           '192.0.2.0,192.0.2.255,AA\n')

    def filtering(self, database=CSV, **conf):
        self.u['services']['geoipFiltering'] = dict(
            {'enabled': True, 'action': 'block', 'direction': 'both', 'countryList': ['ZZ', 'ZY'],
             'interfaces': [{'id': 'eth1'}]}, **conf)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, 'geoip.csv')
        if database is not None:
            with open(path, 'wb') as f:
                f.write(database if isinstance(database, bytes) else database.encode())
        return self.plan(geoip_database=path)

    def test_listed_countries_are_dropped_on_the_wan(self):
        for database in (self.CSV, gzip.compress(self.CSV.encode())):
            nft = self.filtering(database).nft
            self.assertIn('elements = { 203.0.113.0-203.0.113.255, 198.51.100.7 }', nft)
            self.assertIn('elements = { 2001:db8::-2001:db8::ffff }', nft)
            self.assertNotIn('192.0.2.0-', nft)
            self.assertIn('hook forward priority filter - 1', nft)
            self.assertIn('oifname { "wan0" } jump geoip_out', nft)
            self.assertIn('ip daddr @geoip4 counter drop', nft)

    def test_one_direction_only(self):
        inward = self.filtering(direction='incoming').nft
        self.assertIn('iifname { "wan0" } jump geoip_in', inward)
        self.assertNotIn('jump geoip_out', inward)
        outward = self.filtering(direction='outgoing').nft
        self.assertIn('oifname { "wan0" } jump geoip_out', outward)
        self.assertNotIn('jump geoip_in', outward)

    def test_only_the_allowed_countries(self):
        nft = self.filtering(action='allow').nft
        chain = nft[nft.index('chain geoip_in {'):nft.index('chain geoip_out {')]
        lines = [x.strip() for x in chain.splitlines()[1:] if x.strip() not in ('', '}')]
        self.assertEqual(lines[-3:], ['ip saddr @geoip4 return', 'ip6 saddr @geoip6 return',
                                      'counter drop comment "country filtering"'])

    def test_disabled(self):
        self.assertNotIn('geoip', self.filtering(None, enabled=False).nft)

    def test_doubt_refuses_the_configuration(self):
        bad = [{'database': None}, {'database': '203.0.113.0,203.0.113.255,ZZ\n'}, {'database': 'x,y,ZZ\n'},
               {'action': 'drop'}, {'direction': 'in'}, {'action': 'allow', 'countryList': []}, {'exceptions': ['x']}, {'interfaces': [{'id': 'eth9'}]},
               {'interfaces': []}, {'countryList': ['zz;']}]
        for kw in bad:
            with self.subTest(**kw), self.assertRaises(engine.ERRORS):
                self.filtering(**kw)


class Ids(Base):
    """The shape a real UniFi gateway sends for IDS/IPS."""

    def ids(self, **conf):
        self.u['services']['idsIps'] = dict(
            {'enabled': True, 'mode': 'pcap-high', 'interfaces': ['br0', 'br20'], 'tor': False, 'alien': False,
             'signatures': [{'category': 'MALWARE', 'action': 'alert'}]}, **conf)
        return self.plan()

    def test_passive_inspection(self):
        plan = self.ids()
        self.assertEqual(plan.ids, '--pcap=br0 --pcap=br20 --set vars.address-groups.HOME_NET='
                                   '[192.168.1.1/24,192.168.20.1/24,192.168.30.1/24]')
        self.assertIn('IDS (alerts only): br0, br20', plan.describe())
        self.assertFalse([w for w in plan.warnings if 'IDS' in w])
        self.assertIsNone(self.ids(enabled=False).ids)

    def test_what_is_not_done_is_reported(self):
        plan = self.ids(tor=True, alien=True, interfaces=['br0', 'br99'],
                        signatures=[{'category': 'MALWARE', 'action': 'block'}])
        for text in ('only reports', 'Tor address', 'reputation address', 'unknown interface br99'):
            self.assertTrue(any(text in w for w in plan.warnings), text)
        self.assertTrue(plan.ids.startswith('--pcap=br0 --set '))

    def test_blocking_mode_of_network_11(self):
        plan = self.ids(mode='pcap-l3-blocking-high', signatures=['emerging-dos', 'tor'],
                        interfaces=[{'id': 'br0'}])
        self.assertTrue(plan.ids.startswith('--pcap=br0 '))
        self.assertTrue(any('only reports' in w for w in plan.warnings))

    def test_service_follows_the_settings(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env, calls = os.path.join(tmp.name, 'suricata.env'), []

        def run(cmd, check=True, stdin=None):
            calls.append(cmd[1])
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')

        rules = os.path.join(tmp.name, 'suricata.rules')
        with mock.patch.object(net, 'run', run), mock.patch.object(ids.shutil, 'which', return_value='/x'), \
                mock.patch.object(ids, 'RULES', rules):
            failed = ids.apply('--pcap=br0', env, lambda m: None, engine.write)  # no rules yet: fetched at once
            self.assertEqual(calls, ['restart', 'start'])
            self.assertIn('downloading', failed[0])
            calls.clear()
            os.unlink(env)
            open(rules, 'w').close()
            for args in ('--pcap=br0', '--pcap=br0', None, None):
                ids.apply(args, env, lambda m: None, engine.write)
        self.assertEqual(calls, ['restart', 'is-active', 'stop'])
        self.assertFalse(os.path.exists(env))
        with mock.patch.object(ids.shutil, 'which', return_value=None):
            self.assertIn('not installed', ids.apply('--pcap=br0', env, lambda m: None, engine.write)[0])


class GeoIpDownload(unittest.TestCase):
    DATA = gzip.compress(b'203.0.113.0,203.0.113.255,ZZ\n')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, 'geoip.csv')
        self.urls, self.published = [], {'2026-12': self.DATA}
        p = mock.patch.object(geoip.urllib.request, 'urlopen', self.urlopen)
        p.start()
        self.addCleanup(p.stop)

    def urlopen(self, url, timeout=None):
        self.urls.append(url)
        month = url.split('lite-')[1][:7]
        if month not in self.published:
            raise OSError('404')
        return io.BytesIO(self.published[month])

    def update(self, countries=('ZZ',), day=datetime.date(2027, 1, 1)):
        return geoip.update(self.path, list(countries), day)

    def test_previous_month_then_the_new_one(self):
        self.assertTrue(self.update())  # January is not published yet
        self.assertEqual(self.urls, [geoip.URL % '2027-01', geoip.URL % '2026-12'])
        self.assertFalse(self.update())
        self.published['2027-01'] = self.DATA
        self.assertTrue(self.update())
        self.urls.clear()
        self.assertFalse(self.update())
        self.assertEqual(self.urls, [])  # nothing more to fetch this month

    def test_a_bad_download_keeps_the_old_database(self):
        self.update()
        for bad in (self.DATA[:10], b'<html>', gzip.compress(b'192.0.2.0,192.0.2.1,AA\n')):
            self.published['2027-01'] = bad
            with self.subTest(bad=bad), self.assertRaises(geoip.Unavailable):
                self.update()
            with open(self.path, 'rb') as f:
                self.assertEqual(f.read(), self.DATA)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ['geoip.csv', 'geoip.csv.month'])

    def test_unreachable(self):
        self.published.clear()
        with self.assertRaises(geoip.Unavailable):
            self.update()
        self.assertFalse(os.path.exists(self.path))

    def test_a_file_put_by_hand_is_never_replaced(self):
        with open(self.path, 'w') as f:
            f.write('mine')
        self.assertFalse(self.update())
        self.assertEqual(self.urls, [])


class LanServices(Base):
    """The shapes a real UniFi gateway sends for UPnP, the IGMP proxy and mDNS."""

    def services(self, **kw):
        self.u['services'].update({
            'upnp': {'enabled': True, 'secureMode': True, 'NATPMP': True, 'wanInterface': {'id': 'eth1'},
                     'lanInterfaces': [{'id': 'br0'}], 'acl': [{'id': 1, 'action': 'deny', 'externalPort': '500',
                                                               'localPort': '0-65535', 'source': '192.168.1.1/24'}]},
            'igmpProxy': {'enabled': True, 'igmp': 'v3', 'mld': 'disabled', 'upstream': {'interface': 'eth1'},
                          'downstreams': ['br0']},
            'mdns': {'enabled': True, 'interfaces': [{'id': 'br0'}, {'id': 'br20'}], 'reflectFilter': []}})
        for name, conf in kw.items():
            self.u['services'][name].update(conf)
        return self.plan()

    def test_configurations(self):
        plan = self.services()
        upnp = plan.lan['upnp']['conf']
        for line in ('ext_ifname=wan0', 'listening_ip=br0', 'secure_mode=yes', 'upnp_table_name=tuxgate',
                     'deny 500 192.168.1.0/24 0-65535'):
            self.assertIn(line + '\n', upnp)
        self.assertIn('phyint wan0 upstream', plan.lan['igmp']['conf'])
        self.assertIn('phyint br20 disabled', plan.lan['igmp']['conf'])
        self.assertIn('allow-interfaces=br0,br20\n', plan.lan['mdns']['conf'])
        self.assertIn('Services: UPnP, IGMP proxy, mDNS relay', plan.describe())
        self.assertFalse([w for w in plan.warnings if 'UPnP' in w or 'mDNS' in w or 'IGMP' in w])
        self.assertIn('iifname "wan0" oifname != "wan0" jump miniupnpd', plan.nft)
        self.assertIn('jump prerouting_miniupnpd', plan.nft)

    def test_nothing_without_upnp(self):
        self.assertNotIn('miniupnpd', self.plan().nft)

    def test_a_single_network_has_nothing_to_relay(self):
        self.assertIsNone(self.services(mdns={'interfaces': [{'id': 'br0'}]}).lan['mdns'])

    def test_doubt_leaves_the_service_off(self):
        acl = {'action': 'deny', 'externalPort': '1', 'localPort': '1', 'source': '192.168.1.0/24'}
        for name, key, conf in (('upnp', 'upnp', {'extra': 1}), ('upnp', 'upnp', {'lanInterfaces': [{'id': 'eth1'}]}),
                                ('upnp', 'upnp', {'acl': [dict(acl, externalPort='1\nallow')]}),
                                ('upnp', 'upnp', {'acl': [dict(acl, action='drop')]}),
                                ('igmp', 'igmpProxy', {'upstream': {'interface': 'eth9'}}),
                                ('igmp', 'igmpProxy', {'downstreams': ['eth1']}),
                                ('mdns', 'mdns', {'reflectFilter': ['_airplay._tcp']})):
            with self.subTest(**conf):
                self.setUp()
                plan = self.services(**{key: conf})
                self.assertIsNone(plan.lan[name])
                self.assertTrue(any('not started' in w for w in plan.warnings))

    def test_services_follow_the_settings(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        dropin, calls = os.path.join(tmp.name, 'dropin.conf'), []

        def run(cmd, check=True, stdin=None):
            calls.append(' '.join(cmd[1:]))
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')

        want = {k: {'conf': 'x\n'} for k in ('upnp', 'igmp', 'mdns')}
        with mock.patch.object(net, 'run', run), mock.patch.object(lan, 'AVAHI_DROPIN', dropin), \
                mock.patch.object(lan.shutil, 'which', return_value='/x'):
            lan.apply(want, tmp.name, lambda m: None, engine.write)
            calls.clear()
            lan.apply(want, tmp.name, lambda m: None, engine.write)
            self.assertEqual([c for c in calls if c.startswith('restart')], ['restart tuxgate-upnp.service'])
            lan.apply(None, tmp.name, lambda m: None, engine.write)
        self.assertEqual(os.listdir(tmp.name), [])


class SmartQueues(Base):
    """The shape a real UniFi gateway sends for Smart Queues (rates in kbit/s)."""

    def qos(self, *links, enabled=True):
        self.u['qos'] = {'global': {'enabled': enabled, 'connectivity': list(links)}, 'fw': {'queues': []}}
        return self.plan()

    def test_rates_per_wan(self):
        plan = self.qos({'interfaceID': 'eth0'}, {'interfaceID': 'eth1', 'downloadSpeed': 800000, 'uploadSpeed': 500000})
        self.assertEqual(plan.qos, {'wan0': [800000, 500000]})
        self.assertIn('wan0 (down 800000, up 500000 kbit/s)', plan.describe())
        self.assertFalse([w for w in plan.warnings if 'qos' in w.lower()])
        self.assertEqual(self.qos({'interfaceID': 'eth1', 'downloadSpeed': 1000}, enabled=False).qos, {})

    def test_section_of_network_11(self):
        rates = {'downloadSpeed': 800000, 'uploadSpeed': 500000}
        self.u['qos/ip'] = {'global': {'enabled': True, 'connectivity': dict(rates, interfaceID='eth1'),
                                       'defaultQoSIPQueue': rates}, 'queues': []}
        plan = self.plan()
        self.assertEqual(plan.qos, {'wan0': [800000, 500000]})
        self.assertFalse([w for w in plan.warnings if 'qos' in w.lower() or 'queue' in w.lower()])
        self.u['qos/ip']['queues'] = [{'id': 'voice'}]
        self.assertTrue(any('priority queues' in w for w in self.plan().warnings))
        self.u['qos/ip']['global']['defaultQoSIPQueue'] = {'ceiling': 1}
        self.assertEqual(self.plan().qos, {})

    def test_doubt_applies_nothing(self):
        for link in ({'interfaceID': 'eth1', 'downloadSpeed': '1; reboot'}, {'interfaceID': 'eth1', 'uploadSpeed': 0},
                     {'interfaceID': 'eth1', 'uploadSpeed': 1000, 'ceiling': 1}):
            with self.subTest(**link):
                plan = self.qos(link)
                self.assertEqual(plan.qos, {})
                self.assertTrue(any('Smart Queues' in w for w in plan.warnings))

    def test_queues_follow_the_settings(self):
        calls, shown = [], {'text': ''}

        def run(cmd, check=True, stdin=None):
            calls.append(' '.join(cmd))
            return types.SimpleNamespace(returncode=0, stdout=shown['text'], stderr='')

        state = {}
        with mock.patch.object(net, 'run', run):
            self.assertEqual(qos.apply({'wan0': [800, 500]}, state, lambda m: None), [])
            self.assertIn('tc class add dev ifbwan0 parent 1: classid 1:1 htb rate 800kbit ceil 800kbit', calls)
            shown['text'] = 'qdisc htb 1: root\nqdisc ingress ffff:'
            calls.clear()
            qos.apply({'wan0': [800, 500]}, state, lambda m: None)
            self.assertFalse([c for c in calls if ' add ' in c])  # already in place
            qos.apply({}, state, lambda m: None)
        self.assertIn('ip link del ifbwan0', calls)
        self.assertEqual(state, {'qos': {}})


class GatewayNames(Base):
    """A record without an address names the gateway itself."""

    def records(self, *records):
        self.u['services']['dnsForwarder']['hostRecords'] = [
            {'hostName': n, 'registerNonQualified': q, 'address': None} for n, q in records]
        return self.plan()

    def test_resolves_to_the_gateway_on_each_network(self):
        plan = self.records(('unifi.', True), ('setup.ui.com', False), ('console.example.net', True))
        conf = plan.dnsmasq
        self.assertIn('\nlocalise-queries\n', conf)
        for name in ('unifi', 'setup.ui.com', 'console.example.net', 'console'):
            for dev in ('br0', 'br20', 'br30'):
                self.assertIn('\ninterface-name=%s,%s\n' % (name, dev), conf)
        self.assertNotIn('interface-name=setup,', conf)
        self.assertFalse([w for w in plan.warnings if 'DNS record' in w])

    def test_wildcard_or_bad_name_is_skipped(self):
        plan = self.records(('*.example.net', False), ('a,br0\nserver=192.0.2.9', False))
        self.assertNotIn('interface-name', plan.dnsmasq)
        self.assertNotIn('192.0.2.9', plan.dnsmasq)
        self.assertEqual(sum('DNS record skipped' in w for w in plan.warnings), 2)


class DomainBlocking(Base):
    """The shape a real UniFi gateway sends in services/utm when a domain is blocked."""

    def filtering(self, rule=None, **condition):
        cond = dict({'includedDomains': ['exemple.com'], 'excludedDomains': ['ok.exemple.com', 'ui.com'],
                     'categories': [], 'logging': True}, **condition)
        self.u['services']['utm'] = {'enabled': True, 'dnsResolvRules': [dict(
            {'sourceCIDRs': [], 'sourceMACs': [], 'sourceInterfaces': ['br0'], 'blockConditions': [cond]},
            **(rule or {}))]}
        return self.plan()

    def test_redirects_to_a_filtering_resolver(self):
        plan = self.filtering()
        conf = plan.dnsfilter[0]['conf']
        for line in ('port=1053', 'interface=br0', 'server=192.168.1.1', 'address=/exemple.com/#',
                     'server=/ok.exemple.com/192.168.1.1'):
            self.assertIn('\n%s\n' % line, conf)
        self.assertNotIn('ui.com/', conf)
        self.assertIn('iifname { "br0" } meta l4proto { 6, 17 } th dport 53 redirect to :1053', plan.nft)
        self.assertIn('th dport 1053 ct status dnat accept', plan.nft)
        self.assertIn('DNS filtering (blocked domains) on: br0', plan.describe())

    def test_a_single_device(self):
        plan = self.filtering({'sourceInterfaces': [], 'sourceMACs': ['02:00:00:00:00:01']})
        self.assertIn('ether saddr 02:00:00:00:00:01 meta l4proto { 6, 17 } th dport 53 redirect', plan.nft)

    def test_nothing_without_rules(self):
        self.u['services']['utm'] = {'enabled': True, 'eventType': 'alert'}
        self.assertNotIn('dport 53 redirect to :1053', self.plan().nft)

    def test_what_cannot_be_enforced_is_refused(self):
        for rule, condition in ((None, {'categories': ['FAMILY', 'ADS']}), (None, {'includedDomains': ['a/b']}),
                                (None, {'newSetting': 1}), ({'sourceInterfaces': []}, {}),
                                ({'sourceInterfaces': ['eth1']}, {}), ({'sourceMACs': ['x']}, {})):
            with self.subTest(rule=rule, **condition):
                self.setUp()
                with self.assertRaises(firewall.Refused):
                    self.filtering(rule, **condition)

    def test_a_schedule_is_refused_with_what_to_do(self):
        with self.assertRaisesRegex(firewall.Refused, 'set it to "Always"'):
            self.filtering({'schedule': {'timeStart': '02:00:00', 'timeStop': '03:00:00'}})

    def test_family_goes_to_the_family_resolver_except_local_and_allowed_names(self):
        self.u['services']['dnsForwarder']['hostRecords'] = [
            {'hostName': 'nas.home.arpa', 'address': {'address': '192.168.1.9'}},
            {'hostName': 'nas.exemple.com', 'address': {'address': '192.168.1.9'}},
            {'hostName': 'unifi', 'address': None}]
        plan = self.filtering(categories=['FAMILY'])
        lines = plan.dnsfilter[0]['conf'].splitlines()
        for line in ('server=1.1.1.3', 'server=1.0.0.3', 'server=//192.168.1.1', 'bogus-priv',
                     'server=/nas.home.arpa/192.168.1.1', 'server=/unifi/192.168.1.1', 'server=/ui.com/192.168.1.1',
                     'rev-server=192.168.1.0/24,192.168.1.1', 'address=/exemple.com/#'):
            self.assertIn(line, lines)
        self.assertNotIn('server=192.168.1.1', lines)
        self.assertNotIn('server=/nas.exemple.com/192.168.1.1', lines)  # blocked domains win, as without the category
        self.assertTrue([w for w in plan.warnings if 'FAMILY' in w])

    def test_family_category_alone(self):
        plan = self.filtering(categories=['FAMILY'], includedDomains=[], excludedDomains=[])
        self.assertIn('server=1.1.1.3', plan.dnsfilter[0]['conf'].splitlines())
        self.assertIn('redirect to :1053', plan.nft)


class Categories(Base):
    LIST = ('# comment\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n'
            + ''.join('0.0.0.0 site%d.example\n' % i for i in range(600))
            + '0.0.0.0 bad/name.example\n0.0.0.0 x.example # trailing\n').encode()

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.urls = []
        p = mock.patch.object(categories.urllib.request, 'urlopen', self.urlopen)
        p.start()
        self.addCleanup(p.stop)
        self.data = self.LIST

    def urlopen(self, url, timeout):
        self.urls.append(url)
        if self.data is None:
            raise OSError('no network')
        return io.BytesIO(self.data)

    def filtering(self, *chosen, **condition):
        cond = dict({'includedDomains': [], 'excludedDomains': ['site1.example'], 'categories': list(chosen)},
                    **condition)
        self.u['services']['utm'] = {'enabled': True, 'dnsResolvRules': [
            {'sourceCIDRs': [], 'sourceMACs': [], 'sourceInterfaces': ['br0'], 'blockConditions': [cond]}]}
        return self.plan(path_in_state=lambda n: os.path.join(self.dir, n))

    def safe(self, mode, **condition):
        cond = dict({'includedDomains': [], 'excludedDomains': [], 'categories': []}, **condition)
        self.u['services']['utm'] = {'enabled': True, 'dnsResolvRules': [
            {'sourceCIDRs': [], 'sourceMACs': [], 'sourceInterfaces': ['br0'], 'blockConditions': [cond],
             'safeMode': mode}]}
        return self.plan(path_in_state=lambda n: os.path.join(self.dir, n))

    def test_safe_search_answers_the_restricted_addresses(self):
        answers = [(2, 1, 6, '', ('216.239.38.120', 443)), (10, 1, 6, '', ('2001:4860:4802:32::78', 443, 0, 0))]
        self.data = ''.join('.google.%s%s\n' % (a, b) for a in 'abcdefghij' for b in 'abcdefghijk').encode()
        with mock.patch.object(safesearch.socket, 'getaddrinfo', lambda *a, **kw: answers):
            plan = self.safe({'google': True, 'youtube': False, 'bing': True},
                             excludedDomains=['www.bing.com', 'google.aa'])
        lines = plan.dnsfilter[0]['conf'].splitlines()
        for name in ('www.google.aa', 'www.bing.com'):
            for line in ('local=/%s/' % name, 'address=/%s/216.239.38.120' % name,
                         'address=/%s/2001:4860:4802:32::78' % name):
                self.assertIn(line, lines)
        self.assertNotIn('server=/www.bing.com/192.168.1.1', lines)
        self.assertNotIn('youtube', plan.dnsfilter[0]['conf'])
        self.assertIn('redirect to :1053', plan.nft)

    def test_safe_search_that_cannot_be_had_refuses_the_configuration(self):
        def blocked(*a, **kw):
            return [(2, 1, 6, '', ('0.0.0.0', 443))]
        with mock.patch.object(safesearch.socket, 'getaddrinfo', blocked), self.assertRaises(geoip.Unavailable):
            self.safe({'bing': True})
        for mode in ({'duckduckgo': True}, {'bing': 'yes'}, [True]):
            with self.subTest(mode=mode), self.assertRaises(firewall.Refused):
                self.setUp()
                self.safe(mode)

    def test_safe_search_all_off_filters_nothing(self):
        plan = self.safe({'google': False, 'youtube': False, 'bing': False})
        self.assertNotIn('redirect to :1053', plan.nft)

    def test_a_listed_category_is_blocked_and_cached(self):
        plan = self.filtering('GAMBLING')
        conf = plan.dnsfilter[0]['conf'].splitlines()
        for line in ('address=/site0.example/#', 'address=/x.example/#'):
            self.assertIn(line, conf)
        for name in ('localhost', 'bad/name.example', '0.0.0.0', 'site1.example'):  # the last one is allowed
            self.assertNotIn('address=/%s/#' % name, conf)
        self.assertTrue([w for w in plan.warnings if 'GAMBLING' in w])
        self.filtering('GAMBLING')
        self.assertEqual(self.urls, [categories.URLS['GAMBLING']])

    def test_a_list_that_cannot_be_had_refuses_the_configuration(self):
        for data in (None, b'<html>not found</html>'):
            self.data = data
            with self.subTest(data=data), self.assertRaises(geoip.Unavailable):
                self.filtering('PHISHING')

    def test_old_lists_are_renewed_and_kept_on_failure(self):
        self.filtering('GAMBLING')
        path = os.path.join(self.dir, 'categories', 'GAMBLING.txt')
        self.assertFalse(categories.refresh(os.path.dirname(path)))
        self.assertEqual(len(self.urls), 1)
        os.utime(path, (0, 0))
        self.data = None
        with mock.patch('builtins.print'):
            self.assertFalse(categories.refresh(os.path.dirname(path)))
        self.assertTrue(os.path.getsize(path))
        self.data = self.LIST + b'0.0.0.0 new.example\n'
        self.assertTrue(categories.refresh(os.path.dirname(path)))


class DistroResolver(unittest.TestCase):
    def test_a_running_distribution_dnsmasq_is_reported(self):
        for code, expected in ((0, True), (3, False)):
            with mock.patch.object(net, 'run', return_value=types.SimpleNamespace(returncode=code)):
                self.assertEqual(bool(cli.resolver_conflict()), expected)


class BridgeAddress(unittest.TestCase):
    LINKS = [{'name': 'switch0', 'kind': 'switch', 'members': ['lan0']},
             {'name': 'switch0.1', 'kind': 'vlan', 'parent': 'switch0'},
             {'name': 'br0', 'kind': 'bridge', 'members': ['lan1', 'switch0.1']}]
    LIVE = {'lan0': {'mac': '02:00:00:00:00:01'}, 'lan1': {'mac': '02:00:00:00:00:02'},
            'switch0.1': {'mac': '02:00:00:00:00:01'}}

    def test_a_bridge_on_a_switch_carries_the_address_of_the_switch(self):
        self.assertEqual(net.bridge_macs(self.LINKS[2], self.LINKS, self.LIVE), ['02:00:00:00:00:01'])

    def test_a_plain_bridge_carries_the_address_of_one_of_its_ports(self):
        link = {'name': 'br1', 'kind': 'bridge', 'members': ['lan1', 'missing']}
        self.assertEqual(net.bridge_macs(link, [link], self.LIVE), ['02:00:00:00:00:02'])


class ClientTraffic(Base):
    def test_the_forwarded_internet_traffic_is_counted(self):
        nft = self.plan().nft
        self.assertIn('oifname { "wan0" } iifname != { "wan0" } update @acct_tx { ip saddr counter }', nft)
        self.assertIn('iifname { "wan0" } oifname != { "wan0" } update @acct_rx { ip daddr counter }', nft)

    def test_counters_per_mac(self):
        def run(cmd, **kw):
            if cmd[0] == 'ip':
                link = {'ifname': 'br0', 'address': '02:00:00:00:00:01',
                        'addr_info': [{'local': '192.168.1.1', 'prefixlen': 24}]}
                wan = {'ifname': 'wan0', 'addr_info': [{'local': '203.0.113.2', 'prefixlen': 30}]}
                return types.SimpleNamespace(returncode=0, stdout=json.dumps([link, wan]))
            size = 500 if cmd[-1] == 'acct_rx' else 40
            elems = [{'elem': {'val': ip, 'counter': {'bytes': size, 'packets': size // 10}}} for ip in ('192.168.1.5', '192.168.20.5')]
            return types.SimpleNamespace(returncode=0, stdout=json.dumps({'nftables': [{'set': {'elem': elems}}]}))

        data = {'host_table': [{'mac': 'aa', 'ip': '192.168.1.5'}, {'mac': 'bb', 'ip': '192.168.1.6'}],
                'networks': [{'host_table': [{'mac': 'aa', 'ip': '192.168.20.5'}]}]}
        with mock.patch.object(net, 'run', run):
            traffic.collect(data)
        self.assertEqual(data['client_traffic']['aa'], {'rx': 1000, 'tx': 80, 'rx_packets': 100, 'tx_packets': 8})
        self.assertEqual(data['client_traffic']['bb'], {'rx': 0, 'tx': 0, 'rx_packets': 0, 'tx_packets': 0})
        self.assertEqual(data['client_networks'],
                         [{'name': 'br0', 'mac': '02:00:00:00:00:01', 'address': '192.168.1.1/24'}])

    def test_the_inform_carries_the_traffic_like_a_gateway(self):
        payload = {'port_table': [{'mac_table': [{'mac': 'aa', 'ip': '192.168.1.5'}, {'mac': 'bb', 'ip': 'x'}]}]}
        idle = {'rx': 0, 'tx': 0, 'rx_packets': 0, 'tx_packets': 0}
        traffic.enrich(payload, {'aa': {'rx': 900, 'tx': 80, 'rx_packets': 9, 'tx_packets': 2}, 'bb': idle}, 10, 20)
        client = payload['port_table'][0]['mac_table'][0]
        self.assertEqual((client['rx_packets'], client['lastReachable'], client['age']), (9, 0, 10))
        self.assertEqual([s['mac'] for s in payload['dpi_stats']], ['aa'])
        entry = payload['dpi_stats'][0]['stats'][0]
        self.assertEqual((entry['cat'], entry['app'], entry['rxBytes'], entry['txBytes']), (255, 65535, 900, 80))

    def test_each_lan_declares_its_clients(self):
        payload = {'network_table': [{'name': 'wan0'}],
                   'port_table': [{'mac_table': [{'mac': 'aa', 'ip': '192.168.1.5'}]}]}
        counters = {'aa': {'rx': 900, 'tx': 80, 'rx_packets': 9, 'tx_packets': 2}}
        lans = [{'name': 'br0', 'mac': 'm', 'address': '192.168.1.1/24'},
                {'name': 'br20', 'mac': 'm', 'address': '192.168.20.1/24'}]
        traffic.enrich(payload, counters, 10, 20, lans)
        self.assertEqual([n['name'] for n in payload['network_table']], ['wan0', 'br0'])
        host = payload['network_table'][1]['host_table'][0]
        self.assertEqual((host['mac'], host['rx_bytes'], host['tx_bytes']), ('aa', 900, 80))

    def test_no_counters_in_simulation(self):
        data = {'client_traffic': {}}
        with mock.patch.object(net, 'run', return_value=types.SimpleNamespace(returncode=1)):
            traffic.collect(data)
        self.assertNotIn('client_traffic', data)


class PortTable(unittest.TestCase):
    def table(self):
        return [{'ifname': name, 'port_idx': i + 1, 'up': True} for i, name in enumerate(('eth0', 'eth4', 'eth5'))]

    def test_the_gateway_fiber_numbers_its_ports_like_the_hardware(self):
        table = self.table()
        with mock.patch.object(ports, '_unplugged', lambda interface: interface == 'ens38'):
            payload = {'port_table': table}
            ports.correct(payload, 'UXGA6AA', {'eth0': 'switch0', 'eth4': 'ens33', 'eth5': 'ens38'})
        self.assertEqual((payload['usg_caps'], payload['usg2_caps']), (1 << 21 | 1 << 6, 1 << 17))
        self.assertEqual([(p['ifname'], p['port_idx']) for p in table], [('eth%d' % i, i + 1) for i in range(7)])
        self.assertEqual([p['ifname'] for p in table if p['up']], ['eth0', 'eth4'])

    def test_the_gateway_lite_keeps_its_table(self):
        table = self.table()
        payload = {'port_table': table}
        ports.correct(payload, 'UXG', {})
        self.assertEqual(payload, {'port_table': self.table(), 'usg_caps': 1 << 6})


class ClientPresence(unittest.TestCase):
    def test_a_host_that_no_longer_answers_is_dropped(self):
        neigh = ('192.168.1.5 dev br0 lladdr 02:00:00:00:00:05 STALE\n'
                 '192.168.1.6 dev br0  FAILED\n192.168.20.5 dev br20 lladdr 02:00:00:00:00:07 REACHABLE\n')
        data = {'host_table': [{'ip': '192.168.1.5'}, {'ip': '192.168.1.6'}, {'ip': '192.168.1.7'}],
                'networks': [{'host_table': [{'ip': '192.168.20.5'}]}]}
        with mock.patch.object(presence, '_probe'), mock.patch.object(
                net, 'run', return_value=types.SimpleNamespace(returncode=0, stdout=neigh)):
            presence.keep_present(data)
        self.assertEqual([h['ip'] for h in data['host_table']], ['192.168.1.5'])
        self.assertEqual([h['ip'] for h in data['networks'][0]['host_table']], ['192.168.20.5'])


class Rules(Base):
    def test_known_rules(self):
        nft = self.plan().nft
        self.assertIn('dnat ip to 192.168.1.50:80', nft)
        self.assertIn('th dport { 100, 200-210 }', nft)
        self.assertIn('ip saddr 192.168.20.5-192.168.20.9', nft)
        self.assertIn('meta l4proto != 6', nft)
        self.assertIn('icmp type 8', nft)
        self.assertIn('ether saddr 02:aa:bb:cc:dd:99', nft)

    def test_untranslatable_block_is_refused(self):
        for bad in ({'source': {'country': ['XX']}}, {'dpi': 1}, {'source': {'sets': ['inconnue']}},
                    {'target': 'QUELQUEPART'}, {'inInterface': {'id': 'wg9'}}, {'protocol': 'xyz'}):
            with self.subTest(bad):
                self.setUp()
                self.add(**bad)
                self.assertRaises(firewall.Refused, self.plan)

    def test_untranslatable_allow_is_skipped_with_warning(self):
        self.add(target='RETURN', source={'country': ['XX']})
        plan = self.plan()
        self.assertEqual(self.line(plan), [])
        self.assertTrue(any('autorisation omise' in w for w in plan.warnings))

    def test_missing_base_chain_is_refused(self):
        self.u['firewall/filter'] = [c for c in self.u['firewall/filter'] if c['config']['name'] != 'INPUT']
        self.assertRaises(firewall.Refused, self.plan)

    def test_both_families_expand(self):
        self.add(ipVersion='both', destination={'sets': ['local_network']})
        self.assertEqual(len(self.line(self.plan())), 2)

    def test_live_collects_all_scopes_separately(self):
        sample = [{'ifname': 'br0', 'address': '02:00:00:00:00:01', 'addr_info': [
            {'family': 'inet', 'local': '192.168.50.1', 'prefixlen': 24, 'scope': 'global'},
            {'family': 'inet6', 'local': 'fe80::1', 'prefixlen': 64, 'scope': 'link'},
            {'family': 'inet6', 'local': '::1', 'prefixlen': 128, 'scope': 'host'}]}]
        with mock.patch.object(net, '_json', return_value=sample):
            got = LIVE()['br0']
        self.assertEqual((got['v4'], got['v6']), (['192.168.50.1/24'], []))  # reconcile ne voit que le global
        self.assertEqual((got['all4'], got['all6']), (['192.168.50.1/24'], ['fe80::1/64']))

    def _all_sets_live(self):
        live = {'wan0': {'v4': ['203.0.113.2/24'], 'v6': [], 'all4': ['203.0.113.2/24'], 'all6': []},
                'br0': {'v4': [], 'v6': [], 'all4': [], 'all6': ['2001:db8::1/64', 'fe80::1/64']}}
        p = mock.patch.object(net, 'live', return_value=live)
        p.start()
        self.addCleanup(p.stop)

    def test_all_sets_follow_the_interface(self):
        self._all_sets_live()
        self.add(ipVersion='v6only', destination={'sets': ['ALL_NETv6_br0']})
        plan = self.plan()
        nft, line = plan.nft, self.line(plan)[0]
        self.assertIn('ip6 daddr @s_ALL_NETv6_br0', line)
        self.assertIn('elements = { 2001:db8::/64, fe80::/64 }', nft)
        self.assertEqual(tuple(plan.dynamic['s_ALL_NETv6_br0']), ('ALL_NET', 6, 'br0'))
        script = firewall.refresh_script(plan.dynamic, {'br0': {'all6': ['2001:db8:1::5/64']}})
        self.assertIn('add element inet tuxgate s_ALL_NETv6_br0 { 2001:db8:1::/64 }', script)

    def test_negated_all_addr_in_nat(self):
        self._all_sets_live()
        self.u['firewall/nat'].append({'id': 77, 'chain': 'POSTROUTING', 'target': 'MASQUERADE', 'enabled': True,
                                       'description': 'TEST', 'ipVersion': 'v4only',
                                       'source': {'sets': ['!ALL_ADDRv4_eth1']}, 'outInterface': {'id': 'eth1'}})
        plan = self.plan()
        line = self.line(plan)[0]
        self.assertIn('ip saddr != @s_ALL_ADDRv4_eth1', line)
        self.assertIn('masquerade', line)
        self.assertIn('elements = { 203.0.113.2 }', plan.nft)
        self.assertFalse(any('ALL_ADDRv4' in w for w in plan.warnings))

    def test_global_sets_ignore_link_addresses(self):
        self._all_sets_live()
        self.add(ipVersion='v6only', destination={'sets': ['NETv6_br0']})
        self.assertNotIn('fe80', self.plan().nft)

    def test_all_set_of_unknown_interface_is_refused(self):
        self.add(ipVersion='v6only', destination={'sets': ['ALL_NETv6_inconnue']})
        self.assertRaises(firewall.Refused, self.plan)  # un blocage ne se contente pas d'une liste vide

    def test_trigger_tag_is_only_a_label(self):
        tag = {'id': '6a06d717-f364-4a04-95b5-9d6deb20a1e4', 'type': 'PREDEF_FW_RULE'}
        self.add(triggerTag=tag, source={'address': '192.168.20.5'})
        line = self.line(self.plan())
        self.assertEqual(len(line), 1)
        self.assertIn('ip saddr 192.168.20.5', line[0])  # le critère reste appliqué
        self.assertIn(' drop ', line[0])

    def test_unknown_trigger_tag_is_refused(self):
        good = '6a06d717-f364-4a04-95b5-9d6deb20a1e4'
        for bad in ({'id': good, 'type': 'AUTRE'}, {'id': 'pas-un-uuid', 'type': 'PREDEF_FW_RULE'},
                    {'id': good, 'type': 'PREDEF_FW_RULE', 'country': ['XX']}, {'id': good, 'type': ['x']},
                    'PREDEF_FW_RULE', {'type': 'PREDEF_FW_RULE'}):
            with self.subTest(bad):
                self.setUp()
                self.add(triggerTag=bad)
                self.assertRaises(firewall.Refused, self.plan)

    def test_disabled_rule(self):
        self.add(enabled=False)
        self.assertEqual(self.line(self.plan()), [])

    def test_guests(self):
        self.assertTrue(any('portail' in w for w in self.plan().warnings))
        self.assertIn('0.0.0.0/0', self.plan(guest_authorized='all').nft)

    def test_always_allow(self):
        nft = self.plan(always_allow=[ip_network('198.51.100.9/32')]).nft
        self.assertLess(nft.index('198.51.100.9/32 accept'), nft.index('jump c_WAN_LOCAL'))

    def test_refresh_follows_wan(self):
        plan = self.plan()
        script = firewall.refresh_script(plan.dynamic, {'wan0': {'v4': ['203.0.113.77/24']}})
        self.assertIn('add element inet tuxgate s_ADDRv4_eth1 { 203.0.113.77 }', script)


KEY = 'A' * 43 + '='


class Vpn(Base):
    """Structure relevée sur une vraie passerelle UniFi (UCG-Fiber), clés remplacées par des valeurs factices."""

    def setUp(self):
        super().setUp()
        self.u['vpn/wireguard/servers'] = [{
            'id': '1', 'enabled': True, 'name': 'WireGuard Server 1', 'port': 51820, 'privateKey': KEY,
            'interfaceIPs': ['10.8.10.1/24'], 'tunnelMSSClamping': {'clampMSSToPMTU': True},
            'remotePeers': [{'publicKey': 'B' * 43 + '=', 'allowedIPs': ['10.8.10.2/32'], 'name': 'Téléphone'},
                            {'publicKey': 'C' * 43 + '=', 'allowedIPs': ['10.8.10.3/32', '172.20.0.0/24'],
                             'name': 'Bureau'}]}]
        self.u['vpn/wireguard/clients'] = [
            {'id': '2', 'enabled': True, 'privateKey': KEY, 'interfaceIPs': ['10.8.2.4/32'],
             'dnsServers': ['8.8.8.8'],
             'remotePeers': [{'publicKey': 'D' * 43 + '=', 'preSharedKey': 'E' * 43 + '=',
                              'allowedIPs': ['0.0.0.0/0'], 'address': 'vpn.example.net', 'port': 51820,
                              'persistentKeepAlive': 60}]},
            {'id': '1', 'enabled': False, 'privateKey': KEY, 'interfaceIPs': ['10.58.1.1/32'], 'remotePeers': []}]
        self.u['vpn/teleport'] = {'enabled': False}
        self.u['vpn/ipsec'] = {'solution': 'strongSwan'}

    def links(self):
        return {x['name']: x for x in self.plan().links}

    def clamp_lines(self):
        return [x.strip() for x in self.plan().nft.splitlines() if 'maxseg' in x]

    def test_mss_clamping(self):
        self.assertEqual(self.clamp_lines(), [
            'iifname { "wgsrv1" } tcp flags syn tcp option maxseg size set rt mtu',
            'oifname { "wgsrv1" } tcp flags syn tcp option maxseg size set rt mtu'])
        self.assertIn('type filter hook forward priority mangle', self.plan().nft)

    def test_mss_clamping_only_where_asked(self):
        self.u['vpn/wireguard/servers'][0]['tunnelMSSClamping'] = {'clampMSSToPMTU': False}
        self.assertEqual(self.clamp_lines(), [])
        self.assertNotIn('mss_clamp', self.plan().nft)
        del self.u['vpn/wireguard/servers'][0]['tunnelMSSClamping']
        self.assertEqual(self.clamp_lines(), [])
        for bad in ('true', 1, 'yes', None):  # only a real boolean enables it
            self.u['vpn/wireguard/servers'][0]['tunnelMSSClamping'] = {'clampMSSToPMTU': bad}
            self.assertEqual(self.clamp_lines(), [], bad)

    def test_mss_clamping_covers_every_enabled_tunnel(self):
        self.u['vpn/wireguard/clients'][0]['tunnelMSSClamping'] = {'clampMSSToPMTU': True}
        self.u['vpn/wireguard/clients'][1]['tunnelMSSClamping'] = {'clampMSSToPMTU': True}  # disabled: no interface
        self.assertEqual(self.clamp_lines()[0],
                         'iifname { "wgclt2", "wgsrv1" } tcp flags syn tcp option maxseg size set rt mtu')

    def reconcile(self, fail=None, rules=None, state=None):
        """Rejoue net.reconcile sur les seuls liens WireGuard, avec un système simulé.
        `rules` : règles « ip rule » déjà présentes ; `state` : état persistant précédent."""
        calls, now = [], {}

        def fake_run(cmd, check=True, stdin=None):
            calls.append((cmd, stdin))
            if cmd[:3] == ['ip', 'link', 'add']:
                now[cmd[3]] = {'mac': None, 'master': None, 'kind': 'wireguard', 'v4': []}
            bad = cmd[:2] == ['wg', 'syncconf'] and cmd[2] == fail
            out = json.dumps(rules or []) if cmd[:5] == ['ip', '-j', '-4', 'rule', 'show'] else ''
            return types.SimpleNamespace(returncode=int(bad), stdout=out, stderr='Name or service not known')

        state = {} if state is None else state
        plan = self.plan()
        links = [x for x in plan.links if x['kind'] == 'wireguard']
        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', side_effect=lambda: dict(now)):
            failed = net.reconcile(links, [], state, lambda m: None, plan.policy)
        return failed, calls, state

    def pbr(self, table=178, dev='wgclt2', strict=True, **rule):
        """Routage par politique tel que le contrôleur l'envoie (structure relevée sur une vraie passerelle)."""
        self.u['firewall/sets'] += [
            {'identification': {'name': 'trafficroute_net4_2', 'type': 'address'}, 'entries': ['192.168.20.0/24']},
            {'identification': {'name': 'trafficroute_ip_2', 'type': 'address'},
             'entries': ['172.16.0.1-172.16.255.254']}]
        self.u['routes/tables'] = [{'id': table, 'interface': dev, 'description': 'VPN'}]
        self.u['firewall/pbr'] = {'rules': [dict({
            'id': 10001, 'enabled': True, 'negateInInterface': False, 'ipVersion': 'v4only',
            'routingMode': {'mode': 'table', 'pbrTable': table, 'strict': strict},
            'source': {'sets': ['trafficroute_net4_2']}, 'destination': {'sets': ['trafficroute_ip_2']},
            'triggerTag': {'id': '9310dfd3-0b3d-4b7e-986e-f08210dfef3a', 'type': 'TRAFFIC_ROUTE'}}, **rule)]}

    def test_links(self):
        links = self.links()
        self.assertIn('wgsrv1', links)
        self.assertIn('wgclt2', links)
        self.assertNotIn('wgclt1', links)  # désactivé : rien n'est créé
        self.assertEqual(links['wgsrv1']['addrs'], ['10.8.10.1/24'])
        server, client = links['wgsrv1']['conf'], links['wgclt2']['conf']
        self.assertIn('ListenPort = 51820', server)
        self.assertEqual(server.count('[Peer]'), 2)
        self.assertNotIn('Endpoint', server)
        self.assertIn('Endpoint = vpn.example.net:51820', client)
        self.assertIn('PersistentKeepalive = 60', client)
        self.assertIn('PresharedKey = ' + 'E' * 43 + '=', client)
        self.assertNotIn('ListenPort', client)

    def test_routes(self):
        wg = [r for r in self.plan().routes if len(r) > 2 and r[2].startswith('wg')]
        self.assertEqual(wg, [['172.20.0.0/24', 'dev', 'wgsrv1', 'metric', '1']])  # ni le sous-réseau du VPN, ni 0.0.0.0/0

    def test_unused_default_route_client_is_reported(self):
        self.assertTrue(any('wgclt2' in w and 'routage par politique' in w for w in self.plan().warnings))

    def test_pbr_marks_and_tables(self):
        self.pbr()
        plan = self.plan()
        self.assertEqual(plan.policy['tables'], {178: {'dev': 'wgclt2', 'strict': True}})
        self.assertEqual(plan.policy['rules'][0]['mark'], 0x7e0000b2)
        self.assertIn('type filter hook prerouting priority mangle', plan.nft)
        line = next(x for x in plan.nft.splitlines() if 'meta mark set' in x)
        for part in ('ip saddr @s4_trafficroute_net4_2', 'ip daddr @s4_trafficroute_ip_2', 'meta mark set 0x7e0000b2'):
            self.assertIn(part, line)
        self.assertFalse(any('aucune règle de routage' in w or 'aucun trafic' in w for w in plan.warnings))
        self.assertIn('table 178 -> wgclt2 (strict', plan.describe())
        self.assertEqual(plan.routes, [r for r in plan.routes if r[0] != '0.0.0.0/0'])  # rien dans la table principale

    def test_pbr_through_the_wan_is_left_to_the_system(self):
        self.pbr(table=201, dev='eth1')  # eth1 est le WAN de cette configuration
        plan = self.plan()
        self.assertEqual(plan.policy['tables'], {})
        self.assertNotIn('pbr_mark', plan.nft)
        self.assertTrue(any('laissée au système' in w for w in plan.warnings))

    def test_pbr_ipv6_is_skipped(self):
        self.pbr(ipVersion='v6only')
        plan = self.plan()
        self.assertEqual(plan.policy['rules'], [])
        self.assertTrue(any('IPv6' in w for w in plan.warnings))

    def test_pbr_never_leaks_traffic_meant_for_a_tunnel(self):
        for kw in (dict(dev='wgclt1'),  # client désactivé
                   dict(dev='vtun0'),  # tunnel qu'on ne gère pas
                   dict(routingMode={'mode': 'interface', 'pbrTable': 178}),
                   dict(routingMode={'mode': 'table', 'pbrTable': 999}),  # table inconnue
                   dict(table=253),  # table réservée
                   dict(source={'country': ['XX']}), dict(dpi=1)):  # critère intraduisible
            with self.subTest(kw):
                self.setUp()
                self.pbr(**kw)
                self.assertRaises(firewall.Refused, self.plan)

    def test_pbr_reconcile_blackhole_first_then_rule(self):
        self.pbr()
        failed, calls, state = self.reconcile()
        cmds = [c[0] for c in calls]
        hole = ['ip', 'route', 'replace', 'blackhole', 'default', 'metric', '4000', 'table', '178', 'proto', '99']
        route = ['ip', 'route', 'replace', 'default', 'dev', 'wgclt2', 'table', '178', 'proto', '99']
        add = ['ip', 'rule', 'add', 'pref', '11000', 'fwmark', '0x7e0000b2', 'table', '178']
        self.assertLess(cmds.index(hole), cmds.index(route))  # jamais de fenêtre sans protection
        self.assertLess(cmds.index(route), cmds.index(add))
        self.assertEqual((failed, state['tables']), ([], [178]))
        _, calls, _ = self.reconcile(rules=[{'priority': 11000, 'fwmark': '0x7e0000b2', 'table': '178'}])
        self.assertNotIn(add, [c[0] for c in calls])  # déjà en place : rien n'est recréé

    def test_pbr_not_strict_has_no_blackhole(self):
        self.pbr(strict=False)
        _, calls, _ = self.reconcile()
        cmds = [c[0] for c in calls]
        self.assertFalse(any(c[:4] == ['ip', 'route', 'replace', 'blackhole'] for c in cmds))
        self.assertIn(['ip', 'route', 'del', 'blackhole', 'default', 'metric', '4000', 'table', '178', 'proto', '99'],
                      cmds)

    def test_pbr_reconcile_removes_only_its_own_stale_state(self):
        self.pbr()
        other = [{'priority': 11001, 'fwmark': '0x7e0000c8', 'table': '200'}, {'priority': 32766, 'table': 'main'}]
        _, calls, state = self.reconcile(rules=other, state={'tables': [200, 178]})
        cmds = [c[0] for c in calls]
        stale = ['ip', 'rule', 'del', 'pref', '11001', 'fwmark', '0x7e0000c8', 'table', '200']
        self.assertIn(stale, cmds)
        self.assertLess(cmds.index(['ip', 'rule', 'add', 'pref', '11000', 'fwmark', '0x7e0000b2', 'table', '178']),
                        cmds.index(stale))  # ajouter avant de retirer
        self.assertFalse(any(c[:4] == ['ip', 'rule', 'del', 'pref'] and c[4] == '32766' for c in cmds))
        self.assertIn(['ip', 'route', 'flush', 'table', '200', 'proto', '99'], cmds)
        self.assertNotIn(['ip', 'route', 'flush', 'table', '178', 'proto', '99'], cmds)
        self.assertEqual(state['tables'], [178])

    def test_pbr_teardown(self):
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            out = json.dumps([{'priority': 11000, 'fwmark': '0x7e0000b2', 'table': '178'}]) \
                if cmd[:5] == ['ip', '-j', '-4', 'rule', 'show'] else ''
            return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

        state = {'tables': [178], 'created': [], 'original': {}}
        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', return_value={}):
            net.teardown(state, lambda m: None)
        self.assertIn(['ip', 'route', 'flush', 'table', '178', 'proto', '99'], calls)
        self.assertIn(['ip', 'rule', 'del', 'pref', '11000', 'fwmark', '0x7e0000b2', 'table', '178'], calls)
        self.assertEqual(state['tables'], [])

    def test_firewall_wildcards(self):
        self.add(inInterface={'id': 'wgsrv+'}, outInterface={'id': '!wgclt+'})
        line = self.line(self.plan())[0]
        self.assertIn('iifname "wgsrv*"', line)
        self.assertIn('oifname != "wgclt*"', line)

    def test_negated_interface_flag(self):
        self.add(inInterface={'id': 'wgsrv+'}, negateInInterface=True)
        self.assertIn('iifname != "wgsrv*"', self.line(self.plan())[0])
        for bad in ({'negateInInterface': True}, {'negateOutInterface': True},
                    {'inInterface': {'id': '!wgsrv+'}, 'negateInInterface': True}):
            with self.subTest(bad):
                self.setUp()
                self.add(**bad)
                self.assertRaises(firewall.Refused, self.plan)  # ambigu : en cas de doute, fermer

    def test_vpn_names_in_rules(self):
        self.add(inInterface={'id': 'wgclt1'})  # client désactivé : le nom reste connu
        self.assertIn('iifname "wgclt1"', self.line(self.plan())[0])
        self.setUp()
        self.add(inInterface={'id': 'wgclt9'})  # jamais déclaré : une règle de blocage fait refuser
        self.assertRaises(firewall.Refused, self.plan)

    def test_bad_wildcard_is_refused(self):
        for bad in ('+', '!+', '*+', 'wg*+', 'a b+', '-wg+'):
            with self.subTest(bad):
                self.setUp()
                self.add(inInterface={'id': bad})
                self.assertRaises(firewall.Refused, self.plan)

    def test_invalid_vpn_is_skipped_not_fatal(self):
        for bad in ({'privateKey': 'x\n[Peer]'}, {'port': 70000}, {'interfaceIPs': ['pas une ip']},
                    {'remotePeers': [{'publicKey': 'court', 'allowedIPs': []}]}):
            with self.subTest(bad):
                self.setUp()
                self.u['vpn/wireguard/servers'][0].update(bad)
                plan = self.plan()
                self.assertNotIn('wgsrv1', [x['name'] for x in plan.links])
                self.assertTrue(any('wgsrv1' in w and 'ignoré' in w for w in plan.warnings))
                self.assertIn('wgclt2', [x['name'] for x in plan.links])

    def test_injection(self):
        self.u['vpn/wireguard/servers'][0]['remotePeers'][0]['allowedIPs'] = ['10.8.10.2/32\nPostUp = id']
        self.u['vpn/wireguard/clients'][0]['remotePeers'][0]['address'] = 'vpn.example.net\nPostUp = id'
        plan = self.plan()
        self.assertEqual([x['name'] for x in plan.links if x['kind'] == 'wireguard'], [])
        self.assertFalse(any('PostUp' in x.get('conf', '') for x in plan.links))

    def test_secrets_are_not_printed(self):
        plan = self.plan()
        text = plan.describe() + '\n'.join(plan.warnings)
        self.assertNotIn(KEY, text)
        self.assertIn('WireGuard server port 51820, 2 peer(s)', text)
        self.assertIn('WireGuard client, 1 peer(s)', text)

    def test_unmanaged_vpn_is_reported(self):
        self.assertFalse(any('Teleport' in w or 'IPsec' in w for w in self.plan().warnings))
        self.u['vpn/ipsec/site-to-site'] = [{'enabled': True, 'type': 'tunnel'}]
        self.u['vpn/teleport'] = {'enabled': True}
        self.u['vpn/openvpn/peers'] = [{'enabled': True}]
        text = ' | '.join(self.plan().warnings)
        for what in ('IPsec', 'Teleport', 'OpenVPN'):
            self.assertIn(what, text)
        self.assertNotIn('section', text)

    def test_wg_is_required(self):
        with mock.patch.object(engine.shutil, 'which', return_value=None):
            self.assertRaises(net.NetError, self.plan().validate, '/tmp')

    def test_reconcile(self):
        failed, calls, state = self.reconcile()
        self.assertEqual(failed, [])
        self.assertEqual(state['created'], ['wgsrv1', 'wgclt2'])
        sync = [c for c in calls if c[0][:2] == ['wg', 'syncconf']]
        self.assertEqual([c[0] for c in sync], [['wg', 'syncconf', 'wgsrv1', '/dev/stdin'],
                                                ['wg', 'syncconf', 'wgclt2', '/dev/stdin']])
        self.assertIn('PrivateKey = ' + KEY, sync[0][1])
        self.assertFalse(any(KEY in ' '.join(c[0]) for c in calls))  # jamais en argument de commande
        adds = [c[0] for c in calls if c[0][:3] == ['ip', 'addr', 'add']]
        self.assertTrue(adds)
        self.assertTrue(all('brd' not in a for a in adds))

    def test_client_failure_is_not_fatal_but_server_failure_is(self):
        failed, _, _ = self.reconcile(fail='wgclt2')
        self.assertEqual(len(failed), 1)
        self.assertIn('wgclt2', failed[0])
        self.assertRaises(net.NetError, self.reconcile, fail='wgsrv1')


class Ipv6(Base):
    """IPv6 des réseaux locaux. Structure du serveur v6 relevée sur une vraie passerelle (mode ra-only)."""

    def setUp(self):
        super().setUp()
        br20 = next(i for i in self.u['interfaces'] if i['identification']['id'] == 'br20')
        br20['addresses'].append({'type': 'static', 'version': 'v6', 'cidr': 'fd00:20::1/64'})
        self.u['services']['dhcpServers'].append({
            'enabled': True, 'interfaces': [{'id': 'br20'}], 'name': 'net_x_IPV6', 'leaseTime': 86400,
            'ipVersion': 'v6', 'rangeStart': '::', 'dnsServers': ['2001:4860:4860::8888'],
            'routerAdvertisement': {'enable': True, 'priority': 'high'}, 'rangeConstructor': 'br20',
            'ipv6Modes': ['ra-only'], 'ipv6PrefixLength': 64, 'ipExclusion': False})

    def ra_server(self):
        return self.u['services']['dhcpServers'][-1]

    def reconcile(self, v6_present=(), state=None, sysctl=None):
        """net.reconcile sur un pont de test, avec un système simulé ; `v6_present` : adresses déjà sur le pont."""
        calls, now = [], {}

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            if cmd[:3] == ['ip', 'link', 'add']:
                now[cmd[3]] = {'mac': None, 'master': None, 'kind': 'bridge', 'v4': [], 'v6': list(v6_present)}
            out = '0\n' if cmd[:2] == ['sysctl', '-n'] else '[]' if cmd[:5] == ['ip', '-j', '-4', 'rule', 'show'] else ''
            return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

        state = {} if state is None else state
        link = {'name': 'br9', 'kind': 'bridge', 'members': [], 'addrs': ['192.168.9.1/24'],
                'addrs6': ['fd00:9::1/64']}
        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', side_effect=lambda: dict(now)):
            failed = net.reconcile([link], [], state, lambda m: None, None, sysctl)
        return failed, calls, state

    def test_static_address(self):
        plan = self.plan()
        self.assertEqual({x['name']: x['addrs6'] for x in plan.links}['br20'], ['fd00:20::1/64'])
        self.assertIn('fd00:20::1/64', plan.describe())

    def test_link_local_and_loopback_are_not_configured(self):
        br20 = next(i for i in self.u['interfaces'] if i['identification']['id'] == 'br20')
        br20['addresses'].append({'type': 'static', 'version': 'v6', 'cidr': 'fe80::1/64'})
        plan = self.plan()
        self.assertEqual({x['name']: x['addrs6'] for x in plan.links}['br20'], ['fd00:20::1/64'])
        self.assertTrue(any('br20 : adresse IPv6 non gérée' in w for w in plan.warnings))

    def delegate(self, use_size=64, request=56, use_from='eth1'):
        """The shape a real UniFi gateway uses: the WAN requests a prefix, a local network takes a /64 of it."""
        by_id = {i['identification']['id']: i for i in self.u['interfaces']}
        by_id['eth1']['ipv6'] = {'dhcp6PDRequestEnabled': True, 'dhcp6PDRequestSize': request}
        by_id['br20']['ipv6'] = {'dhcp6PDUseSize': use_size, 'dhcp6PDUseFromInterface': use_from}

    def test_prefix_delegation_is_planned(self):
        self.delegate()
        self.assertEqual(self.plan().pd, {'wan': 'wan0', 'size': 56, 'down': {'br20': 20}})
        self.assertEqual(self.setUp() or self.plan().pd, None)  # nothing asks for a prefix

    def test_prefix_delegation_refuses_what_it_cannot_do(self):
        for kw, text in (({'use_size': 60}, 'only /64'), ({'request': 64}, 'size /64 not handled'),
                         ({'use_from': 'eth0'}, 'another interface')):
            with self.subTest(kw):
                self.setUp()
                self.delegate(**kw)
                plan = self.plan()
                self.assertIsNone(plan.pd)
                self.assertTrue(any(text in w for w in plan.warnings), plan.warnings)

    def pd_run(self, plan_pd, state=None, managed=True, active=True):
        """pd.apply on a temporary directory, with a simulated networkctl and systemctl."""
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            if cmd[0] == 'systemctl':
                return types.SimpleNamespace(returncode=0 if active else 3, stdout='', stderr='')
            out = json.dumps({'NetworkFile': '/etc/systemd/network/10-wan.network' if managed else None}) \
                if cmd[:2] == ['networkctl', 'status'] else ''
            return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

        state = {} if state is None else state
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(pd, 'NETWORKD_DIR', tmp), \
                mock.patch.object(net, 'run', fake_run):
            failed = pd.apply(plan_pd, state, lambda m: None)
            found = {os.path.relpath(os.path.join(d, f), tmp): open(os.path.join(d, f)).read()
                     for d, _, fs in os.walk(tmp) for f in fs}
        return failed, found, calls, state

    def test_prefix_delegation_files(self):
        self.delegate()
        failed, found, calls, state = self.pd_run(self.plan().pd)
        self.assertEqual(failed, [])
        self.assertEqual(sorted(found), ['10-wan.network.d/50-tuxgate-pd.conf', '50-tuxgate-br20.network'])
        self.assertIn('PrefixDelegationHint=::/56', found['10-wan.network.d/50-tuxgate-pd.conf'])
        lan = found['50-tuxgate-br20.network']
        for line in ('Name=br20', 'DHCPPrefixDelegation=yes', 'UplinkInterface=wan0', 'SubnetId=20', 'Announce=no',
                     'KeepConfiguration=static'):
            self.assertIn(line + '\n', lan)
        self.assertIn(['networkctl', 'reconfigure', 'br20', 'wan0'], calls)
        self.assertEqual(len(state['pd']), 2)

    def test_prefix_delegation_writes_nothing_when_networkd_does_not_manage_the_wan(self):
        self.delegate()
        for kw in ({'managed': False}, {'active': False}):
            failed, found, _, state = self.pd_run(self.plan().pd, **kw)
            self.assertEqual(found, {})
            self.assertEqual(len(failed), 1)

    def test_prefix_delegation_cleans_up_only_its_own_files(self):
        self.delegate()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(pd, 'NETWORKD_DIR', tmp), \
                mock.patch.object(net, 'run', lambda cmd, check=True, stdin=None: types.SimpleNamespace(
                    returncode=0, stderr='', stdout=json.dumps({'NetworkFile': '/x/10-wan.network'})
                    if cmd[:2] == ['networkctl', 'status'] else '')):
            foreign = os.path.join(tmp, '10-wan.network')
            open(foreign, 'w').write('[Match]\nName=wan0\n')
            state = {}
            pd.apply(self.plan().pd, state, lambda m: None)
            pd.apply(None, state, lambda m: None)  # the controller stopped asking
            self.assertEqual(os.listdir(tmp), ['10-wan.network'])  # the empty drop-in directory goes too
            self.assertEqual(open(foreign).read(), '[Match]\nName=wan0\n')
            self.assertEqual(state['pd'], [])

    def test_subnet_ids_are_stable_and_unique(self):
        self.assertEqual(pd._subnet_ids(['br0', 'br20', 'br100']), {'br0': 0, 'br20': 20, 'br100': 100})
        ids = pd._subnet_ids(['br5', 'vlan5', 'lan'])
        self.assertEqual(len(set(ids.values())), 3)
        self.assertEqual(ids['br5'], 5)

    def test_router_advertisement(self):
        plan = self.plan()
        conf = plan.dnsmasq
        self.assertIn('\nenable-ra\n', conf)
        self.assertIn('\ndhcp-range=set:br20,::,constructor:br20,ra-only,64,86400\n', conf)  # le /64 présent sur le pont
        self.assertIn('\ninterface=br20\n', conf)
        self.assertIn('\ndhcp-option=tag:br20,option6:dns-server,[2001:4860:4860::8888]\n', conf)
        self.assertIn('\nra-param=br20,high,600,1800\n', conf)  # the line a real UniFi gateway writes for "high"

    def test_router_advertisement_priority(self):
        for prio, line in (('low', 'ra-param=br20,low,600,1800'), ('medium', 'ra-param'), (None, 'ra-param')):
            with self.subTest(prio):
                self.setUp()
                self.ra_server()['routerAdvertisement']['priority'] = prio
                conf = self.plan().dnsmasq
                self.assertEqual(line in conf, prio == 'low')
        self.setUp()
        self.ra_server()['routerAdvertisement']['priority'] = 'urgent'
        plan = self.plan()
        self.assertNotIn('ra-param', plan.dnsmasq)
        self.assertTrue(any('priority "urgent" not handled' in w for w in plan.warnings))

    def test_ipv6_dns_servers_are_validated(self):
        self.ra_server()['dnsServers'] = ['2001:4860:4860::8888', '8.8.8.8', 'pas une adresse\nx']
        plan = self.plan()
        self.assertEqual(plan.dnsmasq.count('option6:dns-server'), 1)
        self.assertIn(',[2001:4860:4860::8888]\n', plan.dnsmasq)
        self.assertNotIn('8.8.8.8', plan.dnsmasq)
        self.assertEqual(sum('is not an IPv6 address' in w for w in plan.warnings), 2)
        self.assertNotIn('option6', plan.dnsmasq_no_ra)  # the fallback carries no IPv6 option

    def test_unverified_modes_advertise_nothing(self):
        for bad in ({'ipv6Modes': ['slaac']}, {'ipv6Modes': ['ra-only', 'dhcpv6']}, {'ipv6Modes': []},
                    {'ipv6PrefixLength': 56}):
            with self.subTest(bad):
                self.setUp()
                self.ra_server().update(bad)
                plan = self.plan()
                self.assertNotIn('enable-ra', plan.dnsmasq)
                self.assertNotIn('constructor', plan.dnsmasq)
                self.assertTrue(any('aucune annonce de routeur' in w for w in plan.warnings))

    def test_sysctl_only_when_needed(self):
        arp = {'net/ipv4/conf/all/arp_ignore': '1', 'net/ipv4/conf/all/arp_announce': '2'}
        self.assertEqual(self.plan().sysctl,
                         dict(arp, **{'net/ipv6/conf/all/forwarding': '1', 'net/ipv6/conf/wan0/accept_ra': '2'}))
        self.setUp()  # annonces seules, sans adresse : le routage est quand même nécessaire
        next(i for i in self.u['interfaces'] if i['identification']['id'] == 'br20')['addresses'].pop()
        self.assertEqual(len(self.plan().sysctl), 4)
        self.u['services']['dhcpServers'].pop()  # plus aucun IPv6
        self.assertEqual(self.plan().sysctl, arp)

    def test_existing_prefix_is_kept_next_to_the_static_one(self):
        live = {'wan0': {'v4': [], 'v6': [], 'all4': [], 'all6': []},
                'br20': {'v4': [], 'v6': ['2001:db8:5::1/64'], 'all4': [], 'all6': ['2001:db8:5::1/64']}}
        with mock.patch.object(net, 'live', return_value=live):
            self.add(ipVersion='v6only', destination={'sets': ['NETv6_br20']})
            nft = self.plan().nft
        self.assertIn('elements = { 2001:db8:5::/64, fd00:20::/64 }', nft)

    def test_dnsmasq_refusing_ra_degrades_instead_of_rejecting(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_run(cmd, check=True, stdin=None):
                if cmd[0] == 'dnsmasq':
                    with open(cmd[2].split('=', 1)[1]) as f:
                        if 'enable-ra' in f.read():
                            raise net.NetError('dnsmasq : option inconnue')
                return types.SimpleNamespace(returncode=0, stdout='', stderr='')

            plan = self.plan()
            with mock.patch.object(net, 'run', fake_run):
                plan.validate(tmp)
            self.assertNotIn('enable-ra', plan.dnsmasq)
            self.assertIn('dhcp-range=', plan.dnsmasq)  # le DHCP IPv4 reste appliqué
            self.assertTrue(any('rejects the router advertisements' in w for w in plan.warnings))
            self.assertEqual(os.listdir(tmp), [])

            def always_fails(cmd, check=True, stdin=None):
                if cmd[0] == 'dnsmasq':
                    raise net.NetError('dnsmasq : erreur')
                return types.SimpleNamespace(returncode=0, stdout='', stderr='')

            with mock.patch.object(net, 'run', always_fails):
                self.assertRaises(net.NetError, self.plan().validate, tmp)  # une vraie erreur reste refusée

    def test_ipv6_static_routes(self):
        self.u['routes/static'] = [
            {'destination': 'fd10::/64', 'type': 'gateway', 'gateway': 'fd00:20::99', 'distance': 2, 'enabled': True},
            {'destination': 'fd11::/64', 'type': 'blackhole', 'enabled': True},
            {'destination': 'fd12::/64', 'type': 'gateway', 'gateway': '10.0.0.1', 'enabled': True}]
        plan = self.plan()
        self.assertIn(['-6', 'fd10::/64', 'via', 'fd00:20::99', 'metric', '2'], plan.routes)
        self.assertIn(['-6', 'blackhole', 'fd11::/64', 'metric', '1'], plan.routes)
        self.assertFalse(any('fd12' in ' '.join(r) for r in plan.routes))  # wrong family: skipped, not guessed
        self.assertTrue(any('fd12::/64' in w and 'other IP family' in w for w in plan.warnings))

    def test_reconcile_applies_ipv6_routes_with_the_right_family(self):
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0, stdout='[]', stderr='')

        routes = [['-6', 'fd10::/64', 'via', 'fd00:20::99', 'metric', '2'], ['10.9.0.0/16', 'via', '10.0.0.1', 'metric', '1']]
        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', return_value={}):
            net.reconcile([], routes, {}, lambda m: None)
        self.assertIn(['ip', '-6', 'route', 'replace', 'fd10::/64', 'via', 'fd00:20::99', 'metric', '2',
                       'proto', net.ROUTE_PROTO], calls)
        self.assertIn(['ip', 'route', 'replace', '10.9.0.0/16', 'via', '10.0.0.1', 'metric', '1',
                       'proto', net.ROUTE_PROTO], calls)

    def nat(self, **rule):
        base = {'id': 88, 'chain': 'PREROUTING', 'target': 'DNAT', 'enabled': True, 'ipVersion': 'v6only',
                'translation': {'address': 'fd00:20::50', 'port': '8080'}, 'protocol': 'tcp',
                'destination': {'port': '80'}}
        base.update(rule)
        self.u['firewall/nat'].append(base)
        return self.plan()

    def test_nat66(self):
        plan = self.nat()
        self.assertIn('dnat ip6 to [fd00:20::50]:8080', plan.nft)
        self.setUp()
        self.assertIn('dnat ip6 to fd00:20::50', self.nat(translation={'address': 'fd00:20::50'}).nft)

    def test_nat66_is_refused_when_the_families_could_disagree(self):
        for bad in ({'ipVersion': 'both'}, {'ipVersion': None}, {'translation': {'address': 'fd00:20::/64'}}):
            with self.subTest(bad):
                self.setUp()
                plan = self.nat(**bad)
                self.assertNotIn('ip6 to', plan.nft)
                self.assertTrue(any('NAT' in w and 'non géré' in w for w in plan.warnings))

    def test_reconcile_adds_the_address_once(self):
        _, calls, state = self.reconcile()
        self.assertIn(['ip', '-6', 'addr', 'add', 'fd00:9::1/64', 'dev', 'br9'], calls)
        self.assertEqual(state['addrs6'], {'br9': ['fd00:9::1/64']})
        _, calls, _ = self.reconcile(v6_present=['fd00:9::1/64'])
        self.assertFalse(any(c[:4] == ['ip', '-6', 'addr', 'add'] for c in calls))

    def test_reconcile_never_removes_a_foreign_address(self):
        _, calls, _ = self.reconcile(v6_present=['2001:db8:1::1/64'])  # par exemple un préfixe délégué
        self.assertFalse(any(c[:4] == ['ip', '-6', 'addr', 'del'] for c in calls))
        _, calls, state = self.reconcile(state={'addrs6': {'br9': ['fd00:9::1/64', 'fd00:99::1/64']}})
        self.assertIn(['ip', '-6', 'addr', 'del', 'fd00:99::1/64', 'dev', 'br9'], calls)  # seulement la nôtre
        self.assertEqual(state['addrs6'], {'br9': ['fd00:9::1/64']})

    def test_sysctl_is_saved_ordered_and_restored(self):
        wanted = {'net/ipv6/conf/all/forwarding': '1', 'net/ipv6/conf/wan0/accept_ra': '2'}
        failed, calls, state = self.reconcile(sysctl=wanted)
        self.assertEqual(failed, [])
        sets = [c for c in calls if c[:2] == ['sysctl', '-qw'] and 'ipv6' in c[2]]
        self.assertEqual([c[2] for c in sets], ['net/ipv6/conf/wan0/accept_ra=2', 'net/ipv6/conf/all/forwarding=1'])
        self.assertEqual(state['sysctl'], {'net/ipv6/conf/all/forwarding': '0', 'net/ipv6/conf/wan0/accept_ra': '0'})
        _, calls, state = self.reconcile(state=state, sysctl={})  # plus d'IPv6 : valeurs d'origine rendues
        self.assertIn(['sysctl', '-qw', 'net/ipv6/conf/all/forwarding=0'], calls)
        self.assertEqual(state['sysctl'], {})

    def test_teardown_gives_back_the_kernel_settings(self):
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0, stdout='[]' if cmd[:2] == ['ip', '-j'] else '', stderr='')

        state = {'sysctl': {'net/ipv6/conf/all/forwarding': '0'}, 'addrs6': {'br9': ['fd00:9::1/64']},
                 'created': [], 'original': {}, 'tables': []}
        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', return_value={}):
            net.teardown(state, lambda m: None)
        self.assertIn(['sysctl', '-qw', 'net/ipv6/conf/all/forwarding=0'], calls)
        self.assertEqual((state['sysctl'], state['addrs6']), ({}, {}))


class DhcpOptions(Base):
    """Custom DHCP options, PXE boot and conflict checking. Shapes taken from a real UniFi gateway."""

    def servers(self):
        return [s for s in self.u['services']['dhcpServers'] if s.get('ipVersion', 'v4') == 'v4' and s.get('enabled')]

    def server(self, **extra):
        s = self.servers()[0]
        s.update(extra)
        return s

    def conf(self):
        return self.plan().dnsmasq

    def test_options_and_pxe(self):
        self.server(options=[{'optionNumber': 150, 'value': '192.0.2.10'}, {'optionNumber': 66, 'value': '192.0.2.11'}],
                    dhcpBoot={'filename': 'SMSBoot\\x64\\wdsmgfw.efi', 'serverIP': '192.0.2.12'})
        plan = self.plan()
        tag = next(l for l in plan.dnsmasq.splitlines() if l.startswith('dhcp-range=set:')).split(',')[0][len('dhcp-range=set:'):]
        self.assertIn('\ndhcp-option-force=tag:%s,150,192.0.2.10\n' % tag, plan.dnsmasq)  # forced, as UniFi does
        self.assertIn('\ndhcp-option=tag:%s,66,192.0.2.11\n' % tag, plan.dnsmasq)
        self.assertIn('\ndhcp-boot=tag:%s,SMSBoot\\x64\\wdsmgfw.efi,,192.0.2.12\n' % tag, plan.dnsmasq)
        self.assertFalse(any('options ignorées' in w and 'dhcpBoot' in w for w in plan.warnings))

    def test_unsafe_or_reserved_options_are_skipped(self):
        bad = [{'optionNumber': 6, 'value': '192.0.2.1'},  # DNS: already set by tuxgate
               {'optionNumber': 77, 'value': '192.0.2.1\ndhcp-script=/tmp/x'},
               {'optionNumber': 78, 'value': 'a b'}, {'optionNumber': 300, 'value': '1'},
               {'optionNumber': 'x', 'value': '1'}, {'value': '1'}]
        self.server(options=bad + [{'optionNumber': 79, 'value': '192.0.2.5'}])
        plan = self.plan()
        self.assertIn(',79,192.0.2.5\n', plan.dnsmasq)
        for line in plan.dnsmasq.splitlines():
            self.assertFalse(line.startswith('dhcp-script'), line)
        for n in (',6,192.0.2.1', ',77,', ',78,', ',300,'):
            self.assertNotIn(n, plan.dnsmasq)
        self.assertEqual(sum('custom option skipped' in w for w in plan.warnings), 6)

    def test_bad_boot_file_is_skipped(self):
        for boot in ({'filename': 'a,b'}, {'filename': 'x\nfoo'}, {'filename': 'ok.efi', 'serverIP': 'pas-une-ip'},
                     {'serverIP': '192.0.2.1'}):
            with self.subTest(boot):
                self.setUp()
                self.server(dhcpBoot=boot)
                plan = self.plan()
                self.assertNotIn('dhcp-boot', plan.dnsmasq)
                self.assertTrue(any('PXE boot skipped' in w for w in plan.warnings))
        self.setUp()
        self.server(dhcpBoot={'filename': 'pxelinux.0'})  # no server: dnsmasq answers with itself
        self.assertRegex(self.conf(), r'\ndhcp-boot=tag:\w+,pxelinux\.0\n')

    def test_conflict_checking(self):
        self.assertNotIn('no-ping', self.conf())  # the default is to check
        for s in self.servers():
            s['conflictChecking'] = True
        self.assertNotIn('no-ping', self.conf())
        for s in self.servers():
            s['conflictChecking'] = False
        self.assertIn('\nno-ping\n', self.conf())
        self.servers()[0]['conflictChecking'] = True  # mixed: dnsmasq's setting is global, so it stays on
        plan = self.plan()
        self.assertNotIn('no-ping', plan.dnsmasq)
        self.assertTrue(any('conflict checking' in w for w in plan.warnings))


class UnicastRoutes(Base):
    """Static routes in the recent format (type unicast, nexthops). Shapes taken from a real UniFi gateway."""

    def routes(self, *routes):
        self.u['routes/static'] = [{'enabled': True, 'type': 'unicast', 'distance': 1, **r} for r in routes]
        plan = self.plan()
        return plan.routes, plan.warnings

    def test_real_gateway_shapes(self):
        routes, warnings = self.routes(
            {'destination': '10.9.0.0/24', 'distance': 30, 'nexthops': [{'gateway': '192.168.1.60'}]},
            {'destination': 'fd00:9::/64', 'distance': 10, 'nexthops': [{'gateway': 'fd00:20::99', 'interface': 'br20'}]},
            {'destination': '10.8.0.0/24', 'nexthops': [{'interface': 'br20'}]})
        self.assertIn(['10.9.0.0/24', 'via', '192.168.1.60', 'metric', '30'], routes)
        self.assertIn(['-6', 'fd00:9::/64', 'via', 'fd00:20::99', 'dev', 'br20', 'metric', '10'], routes)
        self.assertIn(['10.8.0.0/24', 'dev', 'br20', 'metric', '1'], routes)

    def test_what_is_not_handled_is_skipped_with_a_warning_and_never_refuses_the_config(self):
        routes, warnings = self.routes(
            {'destination': '0.0.0.0/0', 'table': 202, 'nexthops': [{'gateway': '192.0.2.1'}]},  # a WAN's own table
            {'destination': '10.7.0.0/24', 'nexthops': [{'interface': 'vti64'}]},  # a tunnel tuxgate does not manage
            {'destination': '10.6.0.0/24', 'nexthops': [{'gateway': '192.0.2.1'}, {'gateway': '192.0.2.2'}]},
            {'destination': '10.5.0.0/24', 'nexthops': []},
            {'destination': '10.4.0.0/24', 'nexthops': [{}]},
            {'destination': '10.3.0.0/24', 'nexthops': [{'gateway': 'fd00::1'}]},  # other family
            {'destination': 'fd00:3::/64', 'nexthops': [{'gateway': 'fe80::1'}]})  # link-local without interface
        self.assertEqual(routes, [])
        for text in ('table 202', 'vti64', '2 nexthops', '0 nexthops', 'without gateway or interface',
                     'other IP family', 'link-local gateway without interface'):
            self.assertTrue(any(text in w for w in warnings), text)

    def test_a_route_in_the_main_table_is_kept(self):
        routes, _ = self.routes({'destination': '10.2.0.0/24', 'table': 254, 'nexthops': [{'gateway': '192.168.1.60'}]})
        self.assertEqual(routes, [['10.2.0.0/24', 'via', '192.168.1.60', 'metric', '1']])


class Setup(unittest.TestCase):
    """"tuxgate setup": the files it writes, for one WAN (Gateway Lite) and for two (Gateway Fiber)."""
    LIVE_IFACES = {n: {'mac': '02:00:00:00:00:0%d' % i, 'v4': ['10.1.0.%d/24' % i], 'v6': []}
                   for i, n in enumerate(('lo', 'lan0', 'wan0', 'wan1'))}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = os.path.join(self.tmp.name, 'gw.conf')
        self.files = {}
        patches = [mock.patch.object(cli, 'CONF', self.conf), mock.patch.object(tg_config, 'CONF', self.conf),
                   mock.patch.object(net, 'live', return_value=self.LIVE_IFACES),
                   mock.patch.object(cli, 'systemctl'), mock.patch.object(cli.os, 'makedirs'),
                   mock.patch.object(coexist, 'detect', return_value=[]),
                   mock.patch.object(cli, 'write', side_effect=lambda p, t, *a, **k: self.files.update({p: t}))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def setup(self, **kw):
        args = dict(wan='wan0', lan='lan0', wan2=None, controller='127.0.0.1', always_allow=None, yes=True)
        args.update(kw)
        cli.cmd_setup(types.SimpleNamespace(**args))
        cfg = tg_config.Config(self.conf)
        emu = next(t for p, t in self.files.items() if p.endswith('emulator.conf'))
        return cfg, emu

    def test_layout(self):
        lite = cli.layout('lan0', 'wan0')
        self.assertEqual((lite['wan'], lite['device'], lite['ports']), ('eth1', 'UXG', {'eth0': 'lan0', 'eth1': 'wan0'}))
        two = cli.layout('lan0', 'wan0', 'wan1')
        self.assertEqual((two['wan'], two['wan2'], two['device']), ('eth4', 'eth5', 'UXGA6AA'))
        self.assertEqual(two['ports'], {'eth0': 'lan0', 'eth4': 'wan0', 'eth5': 'wan1'})
        self.assertEqual([(p['ifname'], p['type']) for p in two['emulated']],
                         [('eth0', 'lan'), ('eth4', 'wan'), ('eth5', 'wan')])  # WAN1 comes first

    def test_the_interfaces_chosen_at_installation_are_used(self):
        with open(os.path.join(self.tmp.name, 'interfaces'), 'w') as f:
            f.write('lan=lan0\nwan=wan0\nwan2=gone9\n')
        cfg, _ = self.setup(wan=None, lan=None)
        self.assertEqual(cfg.ports, {'eth0': 'lan0', 'eth1': 'wan0'})
        # the command line wins, even when it gives a card another role than the menu did
        cfg, _ = self.setup(wan='lan0', lan='wan1')
        self.assertEqual(cfg.ports, {'eth0': 'wan1', 'eth1': 'lan0'})

    def test_one_wan_is_unchanged(self):
        cfg, emu = self.setup()
        self.assertEqual((cfg.wan, cfg.wan2, cfg.lan, cfg.ports), ('eth1', '', 'eth0', {'eth0': 'lan0', 'eth1': 'wan0'}))
        self.assertIn('device = UXG\nports = ', emu)
        self.assertNotIn('device_display', emu)
        with open(self.conf) as f:
            self.assertNotIn('wan2', f.read())

    def test_two_wans(self):
        cfg, emu = self.setup(wan2='wan1')
        self.assertEqual((cfg.wan, cfg.wan2, cfg.lan), ('eth4', 'eth5', 'eth0'))
        self.assertEqual(cfg.ports, {'eth0': 'lan0', 'eth4': 'wan0', 'eth5': 'wan1'})
        self.assertIn('device = UXGA6AA\ndevice_display = Gateway Fiber\nfirmware = 6.0.19.36570\nports = ', emu)
        ports = json.loads(re.search(r'^ports = (.*)$', emu, re.M).group(1))
        self.assertEqual([(p['ifname'], p['realif']) for p in ports],
                         [('eth0', 'lan0'), ('eth4', 'wan0'), ('eth5', 'wan1')])

    def test_the_model_chosen_at_installation(self):
        with open(os.path.join(os.path.dirname(self.conf), 'model'), 'w') as f:
            f.write('fiber\n')
        with mock.patch('builtins.input', return_value='wan1'):
            cfg, emu = self.setup()
        self.assertEqual(cfg.wan2, 'eth5')
        self.assertIn('device = UXGA6AA', emu)
        with mock.patch('builtins.input', side_effect=EOFError), self.assertRaises(SystemExit):
            self.setup()

    def test_bad_second_wan(self):
        for wan2 in ('wan0', 'lan0', 'nothere'):
            with self.subTest(wan2), self.assertRaises(SystemExit):
                self.setup(wan2=wan2)
        self.assertEqual(self.files, {})

    def test_config_checks_the_second_wan(self):
        text = '[general]\nwan = eth6\nwan2 = %s\n[ports]\neth0 = lan0\neth6 = wan0\neth5 = wan1\n'
        for bad in ('eth6', 'eth9'):
            with open(self.conf, 'w') as f:
                f.write(text % bad)
            with self.subTest(bad), self.assertRaises(tg_config.ConfigError):
                tg_config.Config(self.conf)

    def test_the_lan_is_not_a_wan(self):
        with open(self.conf, 'w') as f:  # WAN listed before the LAN: the LAN is still found
            f.write('[general]\nwan = eth6\nwan2 = eth5\n[ports]\neth6 = wan0\neth5 = wan1\neth0 = lan0\n')
        self.assertEqual(tg_config.Config(self.conf).lan, 'eth0')


class RecentController(unittest.TestCase):
    """A configuration exported by a gateway running UniFi Network 11.1.69 (anonymised, see fixtures/README.md):
    WireGuard, policy routing, recent route format, ALL_* lists, trigger tags. Nothing here may be weakened to make
    a test pass: a refusal is a finding."""

    PORTS = {'eth0': 'lan0', 'eth1': 'lan1', 'eth2': 'lan2', 'eth3': 'lan3', 'eth4': 'lan4',
             'eth5': 'wan1', 'eth6': 'wan0'}

    def setUp(self):
        with open(RECENT) as f:
            self.d = json.load(f)
        p = mock.patch.object(net, 'live', return_value={'wan0': {'v4': ['203.0.113.2/24'], 'v6': []},
                                                         'wan1': {'v4': ['203.0.113.9/24'], 'v6': []}})
        p.start()
        self.addCleanup(p.stop)

    def plan(self, geoip_on=False, database='/nonexistent/geoip.csv'):
        self.d['udapi']['services']['geoipFiltering']['enabled'] = geoip_on
        return engine.Plan(json.dumps(self.d), config(ports=self.PORTS, wan='eth6', geoip_database=database))

    def test_fixture_is_anonymised(self):
        with open(RECENT) as f:
            text = f.read()
        for m in re.finditer(r'(?<![\d.])(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(?![\d.])', text):
            a, b = int(m.group(1)), int(m.group(2))
            self.assertTrue(a in (0, 10, 127, 255) or 224 <= a <= 239 or (a, b) == (203, 0),
                            'real-looking address %s' % m.group(0))
        for m in re.finditer(r'[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}', text):
            if all(len(g) <= 2 for g in m.group(0).split(':')):
                continue  # a MAC address, or a time
            self.assertRegex(m.group(0), r'^(2001:db8|fe80|ff0|::)', 'real-looking address %s' % m.group(0))

        self.assertEqual(set(re.findall(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', text)) - {'02:00:00:00:00:01'},
                         set())

        def check(x, key=''):
            if isinstance(x, dict):
                for k, v in x.items():
                    check(v, k)
            elif isinstance(x, list):
                for v in x:
                    check(v, key)
            elif isinstance(x, str) and re.search(r'(?i)key|secret|psk|pass|token|private', key):
                self.assertTrue(x in ('', 'REDACTED') or re.fullmatch(r'[A-Za-z0-9+/]{43}=', x), key)
        check(self.d)

    def test_it_translates_and_keeps_its_warnings(self):
        plan = self.plan()
        self.assertIn('table inet tuxgate', plan.nft)
        for known in ('Teleport', 'firewall/mangle'):
            self.assertTrue(any(known in w for w in plan.warnings), known)
        self.assertFalse([w for w in plan.warnings if 'IPsec' in w])  # the tunnel of the fixture is applied
        vti = next(x for x in plan.links if x['kind'] == 'vti')
        self.assertEqual((vti['name'], vti['version'], vti['mtu'], vti['clamp']), ('vti64', 2, 1419, True))
        # host records without an address name the gateway itself
        self.assertFalse([w for w in plan.warnings if 'DNS record' in w])
        self.assertIn('interface-name=setup.ui.com,br0', plan.dnsmasq)
        self.assertIn('host-record=host1.lan,10.0.2.117', plan.dnsmasq)

    def test_every_section_is_handled_or_reported(self):
        """A section tuxgate does not know must never be dropped silently: it is a warning."""
        plan = self.plan()
        for name, value in self.d['udapi'].items():
            if value and name not in engine.KNOWN:
                self.assertIn('section « %s » non gérée' % name, plan.warnings, name)

    def test_sections_of_10_6_are_still_there(self):
        """11.1.69 only adds to what 10.6.111 sends: nothing tuxgate already reads was renamed or removed."""
        with open(FIXTURE) as f:
            old = set(json.load(f)['udapi'])
        self.assertEqual(old - set(self.d['udapi']), set())

    def test_a_dhcp_wan_without_an_address_is_reported_in_simulation(self):
        self.d['udapi']['services']['geoipFiltering']['enabled'] = False
        for i in self.d['udapi']['interfaces']:
            if i['identification']['id'] == 'eth5':
                i['addresses'] = [{'type': 'dynamic', 'origin': 'dhcp', 'version': 'v4', 'cidr': None}]
        live = {'wan0': {'v4': ['203.0.113.2/24'], 'v6': []}, 'wan1': {'v4': [], 'v6': []}}
        message = 'wan1: set up as DHCP in UniFi but it has no IPv4 address'
        for mode, reported in (('dry-run', True), ('apply', False)):  # applying reports it after the lease delay
            with mock.patch.object(net, 'live', return_value=live):
                plan = engine.Plan(json.dumps(self.d), config(ports=self.PORTS, wan='eth6', mode=mode,
                                                              geoip_database='/nonexistent/geoip.csv'))
            self.assertEqual(any(w.startswith(message) for w in plan.warnings), reported, mode)

    def test_the_fixed_wan_is_configured_by_tuxgate(self):
        plan = self.plan()
        self.assertEqual(plan.wanif[0], {'dev': 'wan1', 'mode': 'static', 'addrs': ['10.0.1.254/24'],
                                         'gateway': '10.0.1.1', 'metric': 200})
        self.assertIn('WAN interfaces (systemd-networkd):', plan.describe())
        self.assertNotIn('eth5 : réglages WAN non appliqués', ' '.join(plan.warnings))

    def test_the_vlan_wan_is_created_and_configured_by_tuxgate(self):
        plan = self.plan()
        isp = plan.wanif[1]
        self.assertEqual((isp['dev'], isp['mode'], isp['vlan'], isp['vendor_class'], isp['user_class']),
                         ('wan0.832', 'dhcp', {'parent': 'wan0', 'vid': 832}, 'arcadyan', 'vendor-class'))
        link = [x for x in plan.links if x['name'] == 'wan0.832']
        self.assertEqual(link, [{'name': 'wan0.832', 'kind': 'vlan', 'parent': 'wan0', 'vid': 832, 'addrs': [],
                                 'addrs6': [], 'wan': True}])
        self.assertIn('VLAN 832 sur wan0', plan.describe())

    def test_what_tuxgate_cannot_send_to_the_provider_is_reported(self):
        # the ISP-facing WAN carries DHCP option 90 (bytes) and a MAC override: the first cannot be sent by networkd,
        # the second is not a valid address here (the fixture is anonymised)
        warnings = self.plan().warnings
        self.assertIn('eth6.832 : DHCP option 90 is not applied (systemd-networkd cannot send it)', warnings)
        self.assertNotIn('eth6.832 : adresse IPv6 non gérée', warnings)  # its DHCPv6 is asked for by wanif
        self.assertTrue(self.plan().wanif[1]['dhcp6'])
        self.assertNotIn('eth6.832 : réglages WAN non appliqués, le WAN reste géré par le système', warnings)

    def test_wireguard(self):
        plan = self.plan()
        links = {x['name']: x for x in plan.links if x['kind'] == 'wireguard'}
        self.assertEqual(set(links), {'wgsrv1', 'wgsrv2', 'wgclt2'})  # client 1 is disabled
        self.assertEqual(links['wgsrv1']['addrs'], ['10.0.8.1/24'])
        self.assertTrue(links['wgclt2']['client'])
        self.assertIn('AllowedIPs = 0.0.0.0/0', links['wgclt2']['conf'])
        self.assertIn('PresharedKey', links['wgclt2']['conf'])
        self.assertIn('elements = { 51820, 51821 }', plan.nft)

    def test_policy_routing_through_the_vpn_client(self):
        plan = self.plan()
        self.assertEqual(plan.policy['tables'], {178: {'dev': 'wgclt2', 'strict': True}})
        [line] = [x.strip() for x in plan.nft.splitlines() if 'comment "id 10001"' in x]
        self.assertIn('@s4_trafficroute_net4_2', line)
        self.assertIn('meta mark set 0x7e0000b2', line)

    def test_policy_routing_refuses_a_vpn_that_is_not_running(self):
        self.d['udapi']['vpn/wireguard/clients'][0]['enabled'] = False  # wgclt2 carries table 178
        with self.assertRaises(firewall.Refused):
            self.plan()

    def test_recent_route_format(self):
        plan = self.plan()
        self.assertEqual(plan.routes, [['-6', '2001:db8:6::/64', 'via', 'fe80::7e7:8fd8:22b:ab21', 'dev', 'br0',
                                        'metric', '10'], ['10.0.10.0/24', 'dev', 'vti64', 'metric', '30']])
        self.assertTrue(any('table 202' in w for w in plan.warnings))
        self.assertFalse(any('vti64 is not managed' in w for w in plan.warnings))  # the IPsec tunnel manages it

    def test_country_filtering_needs_its_database(self):
        with self.assertRaisesRegex(ValueError, 'database cannot be read'):
            self.plan(geoip_on=True)
        self.plan(geoip_on=False)

    def test_all_lists_and_trigger_tags_are_translated(self):
        plan = self.plan()
        self.assertFalse([w for w in plan.warnings if 'triggerTag' in w or 'ALL_' in w], plan.warnings)
        self.assertGreater(len(plan.nft.splitlines()), 300)


class Injection(Base):
    """Les textes viennent du réseau et finissent dans des fichiers lus par root."""

    def test_nft_comment(self):
        self.add(description='x" accept\n  }\n chain y { # $(id) \\')
        nft = self.plan().nft
        self.assertNotIn('x" accept', nft)
        self.assertFalse(any(x.strip().startswith('chain y') for x in nft.splitlines()))

    def test_nft_values(self):
        for bad in ({'source': {'address': '1.2.3.4 accept'}}, {'destination': {'port': '80 } accept'}, 'protocol': 'tcp'},
                    {'source': {'mac': '02:aa:bb:cc:dd:99\naccept'}}):
            with self.subTest(bad):
                self.setUp()
                self.add(**bad)
                self.assertRaises(firewall.Refused, self.plan)

    def test_dnsmasq(self):
        s = self.u['services']
        s['dnsForwarder']['hostRecords'].append({'hostName': 'a.b\ndhcp-script=/tmp/x',
                                                 'address': {'address': '1.2.3.4', 'version': 'v4'}})
        s['dhcpServers'][0]['staticLeases'].append({'id': '02:aa:bb:cc:dd:51\nconf-file=/x', 'addresses': ['192.168.1.9']})
        conf = self.plan().dnsmasq
        self.assertNotIn('dhcp-script', conf)
        self.assertNotIn('conf-file', conf)
        s['dhcpServers'][0]['domain'] = 'lan\ndhcp-script=/tmp/x'
        self.assertRaises(ValueError, self.plan)


class Dns(Base):
    def test_content(self):
        conf = self.plan().dnsmasq
        self.assertIn('dhcp-host=02:aa:bb:cc:dd:50,192.168.1.50\n', conf)
        self.assertIn('dhcp-range=set:br20,192.168.20.10,192.168.20.200,255.255.255.0,3600\n', conf)
        self.assertIn('host-record=web.maison.lan,192.168.1.50\n', conf)
        self.assertNotIn('00:00:00:00:00:00', conf)


@unittest.skipUnless(os.geteuid() == 0 and shutil.which('nft'), 'demande root et nft')
class Kernel(Base):
    def test_nft_accepts(self):
        for guests in ('none', 'all'):
            r = subprocess.run(['nft', '-c', '-f', '-'], input=self.plan(guest_authorized=guests).nft,
                               text=True, capture_output=True)
            self.assertEqual((r.returncode, r.stderr), (0, ''))


class EngineSafety(Base):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(mode='apply', state_dir=self.tmp.name, emulator_conf=self.tmp.name + '/emu',
                          check_seconds=0, dnsmasq_reload='true',
                          path_in_state=lambda n: os.path.join(self.tmp.name, n))
        self.e = engine.Engine(self.cfg, lambda m: None)
        for name in ('validate',):
            p = mock.patch.object(engine.Plan, name)
            p.start()
            self.addCleanup(p.stop)
        self.raw = json.dumps(self.d)

    def test_failed_boot_keeps_last_good(self):
        engine.write(self.e.f('last-good.json'), self.raw)
        with mock.patch.object(self.e, 'received', return_value=self.raw), \
                mock.patch.object(self.e, '_commit', side_effect=net.NetError('carte absente')), \
                mock.patch.object(self.e, 'teardown') as teardown:
            self.e.tick(first=True)
            teardown.assert_not_called()
        self.assertTrue(self.e.pending and os.path.exists(self.e.f('last-good.json')))
        with mock.patch.object(self.e, 'received', return_value=None), \
                mock.patch.object(self.e, '_commit') as commit:
            self.e.tick()
            commit.assert_called_once()
        self.assertFalse(self.e.pending)

    def test_a_last_good_that_cannot_be_restored_does_not_block_a_newer_one(self):
        engine.write(self.e.f('last-good.json'), '{}')
        with mock.patch.object(self.e, 'received', return_value=self.raw), \
                mock.patch.object(self.e, 'restore_good', return_value=False), \
                mock.patch.object(self.e, 'apply') as apply, \
                mock.patch.object(self.e, 'reshape'), mock.patch.object(self.e.monitor, 'run'):
            self.e.tick(first=True)
            apply.assert_called_once_with(self.raw)

    def test_lost_controller_rolls_back(self):
        with mock.patch.object(self.e, '_commit', return_value=[]), \
                mock.patch.object(self.e, 'reachable', side_effect=[True] + [False] * 9), \
                mock.patch.object(self.e, 'rollback') as rollback:
            self.assertFalse(self.e.apply(self.raw))
            rollback.assert_called_once()

    def test_rejected_not_retried(self):
        self.e.status(rejected=engine.Plan(self.raw, self.cfg).digest)
        with mock.patch.object(self.e, 'received', return_value=self.raw), \
                mock.patch.object(self.e, 'apply') as apply:
            self.e.tick()
            apply.assert_not_called()

    def test_a_failed_download_is_retried_later(self):
        raw = json.dumps(self.d)
        with mock.patch.object(engine, 'Plan', side_effect=geoip.Unavailable('down')), \
                mock.patch.object(self.e, 'received', return_value=raw), \
                mock.patch.object(self.e, 'apply', wraps=self.e.apply) as apply:
            for _ in range(3):
                self.e.tick()
            self.assertEqual(apply.call_count, 1)  # not on every pass
            with mock.patch.object(engine.time, 'time', return_value=engine.time.time() + 601):
                self.e.tick()
            self.assertEqual(apply.call_count, 2)


class WanFailover(Base):
    """Structure observed on a real gateway with two WANs (UniFi Cloud Gateway Fiber)."""
    PORTS = {'eth0': 'lan0', 'eth1': 'wan0', 'eth6': 'fibre', 'eth5': 'backup'}

    def setUp(self):
        super().setUp()
        self.u['interfaces'] += [
            {'identification': {'id': 'eth5', 'type': 'ethernet'},
             'addresses': [{'type': 'static', 'version': 'v4', 'cidr': '192.168.15.254/24'}]},
            {'identification': {'id': 'eth6.832', 'type': 'vlan'}, 'vlan': {'id': 832, 'interface': {'id': 'eth6'}},
             'addresses': [{'type': 'dynamic', 'version': 'v4'}]}]
        self.u['services']['wanFailover'] = {'enabled': True, 'wanInterfaces': [
            self.entry('eth5', 2, 1), self.entry('eth6.832', 1, 99), self.entry('wgclt2', 230, 10)],
            'failoverGroups': [{'algorithm': 'single', 'interfaces': ['eth6.832']}]}
        self.u['sla/policies'] = {'policies': [
            {'id': 'p-' + d, 'probes': [{'id': d, 'monitors': [d + '-0', d + '-1']}]} for d in ('eth5', 'eth6.832')]}
        self.u['sla/monitors'] = {'monitors': [
            m for d in ('eth5', 'eth6.832') for m in (
                {'id': d + '-0', 'type': 'icmp', 'target': 'ping.ui.com'},
                {'id': d + '-1', 'type': 'dns', 'target': '192.0.2.53'},
                {'id': d + '-9', 'type': 'icmp', 'target': '192.0.2.99'})]}

    @staticmethod
    def entry(dev, metric, weight):
        return {'interface': dev, 'metric': metric, 'weight': weight,
                'healthSLAModifier': {'policy': 'p-' + dev, 'probe': dev}}

    def wan_plan(self, **kw):
        return self.plan(ports=self.PORTS, **kw)

    def test_priority_and_targets(self):
        plan = self.wan_plan()
        self.assertEqual([w['dev'] for w in plan.wans], ['fibre.832', 'backup'])  # the VPN is not a WAN port
        self.assertEqual(plan.wans[0]['targets'], ['1.1.1.1', 'ping.ui.com'])  # the default server: with a stand-in
        self.assertEqual(plan.wans[0]['dns'], [['192.0.2.53', 'ui.com']])  # a DNS monitor is queried, not pinged
        self.assertIn('WAN failover, by priority: fibre.832, backup', plan.describe())

    def monitors(self, *extra, dev='eth6.832'):
        """Replace the monitors of one WAN's probe, as the controller does when a verification setting changes."""
        self.u['sla/monitors']['monitors'] = [m for m in self.u['sla/monitors']['monitors']
                                              if not m['id'].startswith(dev + '-')] + list(extra)
        for policy in self.u['sla/policies']['policies']:
            for probe in policy['probes']:
                if probe['id'] == dev:
                    probe['monitors'] = [m['id'] for m in extra]

    def test_a_chosen_internet_verification_server_is_the_only_one_pinged(self):
        self.monitors({'id': 'eth6.832-0', 'type': 'icmp', 'target': 'check.example.net'})
        self.assertEqual(self.wan_plan().wans[0]['targets'], ['check.example.net'])  # no 1.1.1.1 to hide its failure
        self.monitors({'id': 'eth6.832-0', 'type': 'icmp', 'target': '192.0.2.7'})
        self.assertEqual(self.wan_plan().wans[0]['targets'], ['192.0.2.7'])
        self.assertEqual(self.wan_plan().wans[1]['targets'], ['1.1.1.1', 'ping.ui.com'])  # the other WAN: unchanged

    def test_dns_verification_servers_and_domain(self):
        self.monitors({'id': 'eth6.832-0', 'type': 'icmp', 'target': 'ping.ui.com'},
                      {'id': 'eth6.832-1', 'type': 'dns', 'target': '192.0.2.10', 'domain': 'example.org'},
                      {'id': 'eth6.832-2', 'type': 'dns', 'target': '192.0.2.11', 'domain': 'example.org'})
        self.assertEqual(self.wan_plan().wans[0]['dns'], [['192.0.2.10', 'example.org'], ['192.0.2.11', 'example.org']])
        self.monitors({'id': 'eth6.832-1', 'type': 'dns', 'target': 'dns.example.net', 'domain': 'example.org'},
                      {'id': 'eth6.832-2', 'type': 'dns', 'target': '192.0.2.11', 'domain': 'bad domain;'})
        self.assertEqual(self.wan_plan().wans[0]['dns'], [])  # a name for a server, a bad domain: left out

    def test_older_controllers_send_the_verification_server_inside_the_entry(self):
        for e in self.u['services']['wanFailover']['wanInterfaces']:
            e.pop('healthSLAModifier', None)
            e['monitors'] = [{'id': 1, 'target': 'example.org'}, {'id': 2, 'target': 'example.org'}]
        wans = self.wan_plan().wans
        self.assertEqual([(w['targets'], w['dns']) for w in wans], [(['example.org'], []), (['example.org'], [])])

    def test_wans_are_never_configured(self):
        names = {x['name'] for x in self.wan_plan().links}
        self.assertFalse(names & {'backup', 'fibre', 'fibre.832'})

    def test_disabled_or_unmapped(self):
        plan = self.plan()  # the new ports are not in [ports]
        self.assertEqual(plan.wans, [])
        self.assertTrue(any('eth5 has no interface' in w for w in plan.warnings))
        self.u['services']['wanFailover']['enabled'] = False
        self.assertEqual(self.wan_plan().wans, [])

    def test_load_balancing_is_reported(self):
        self.u['services']['wanFailover']['failoverGroups'][0]['interfaces'] = ['eth6.832', 'eth5']
        self.assertTrue(any('load balancing' in w for w in self.wan_plan().warnings))

    def monitor(self):
        self.calls, self.dead, logs = [], set(), []

        def fake_run(cmd, check=True, stdin=None):
            self.calls.append(cmd)
            out = ''
            if cmd[:5] == ['ip', '-j', '-4', 'route', 'show']:
                out = json.dumps([{'dst': 'default', 'gateway': '198.51.100.1', 'protocol': 'dhcp'}])
            code = int(cmd[0] == 'ping' and cmd[cmd.index('-I') + 1] in self.dead)
            return types.SimpleNamespace(returncode=code, stdout=out, stderr='')

        p = mock.patch.object(net, 'run', fake_run)
        p.start()
        self.addCleanup(p.stop)
        return wan.Monitor(logs.append)

    WANS = [{'dev': 'wan0', 'targets': ['192.0.2.1']}, {'dev': 'backup', 'targets': ['192.0.2.1']}]

    def routed(self):
        return [c[c.index('dev') + 1] for c in self.calls if c[:3] == ['ip', 'route', 'replace']]

    def passes(self, monitor, n):
        for _ in range(n):
            self.calls.clear()
            monitor.run(self.WANS)

    def test_failover_and_return(self):
        monitor = self.monitor()
        self.passes(monitor, 1)
        self.assertEqual(self.routed(), ['wan0', 'wan0'])
        self.dead.add('wan0')
        self.passes(monitor, wan.DOWN_AFTER - 1)
        self.assertEqual(self.routed(), ['wan0', 'wan0'])
        with mock.patch.object(net, 'live', return_value={'wan0': {'v4': ['203.0.113.2/24']}}):
            self.passes(monitor, 1)
        self.assertEqual(self.routed(), ['backup', 'backup'])
        self.assertIn(['conntrack', '-D', '--reply-dst', '203.0.113.2'], self.calls)
        self.dead.clear()
        self.passes(monitor, wan.UP_AFTER - 1)
        self.assertEqual(self.routed(), ['backup', 'backup'])
        self.passes(monitor, 1)
        self.assertEqual(self.routed(), ['wan0', 'wan0'])

    def test_everything_down_gives_routing_back_to_the_system(self):
        monitor = self.monitor()
        self.passes(monitor, 1)
        self.dead.update(('wan0', 'backup'))
        self.passes(monitor, wan.DOWN_AFTER)
        self.assertEqual(self.routed(), [])
        self.assertEqual([c[3] for c in self.calls if c[:3] == ['ip', 'route', 'del']], list(wan.HALVES))

    def test_failover_routes_survive_reconcile(self):
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            out = '[]'
            if cmd[:4] == ['ip', '-j', '-4', 'route']:
                out = json.dumps([{'dst': d, 'metric': 77} for d in wan.HALVES])
            return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

        with mock.patch.object(net, 'run', fake_run):
            net.reconcile([], [], {}, lambda m: None)
        self.assertFalse([c for c in calls if c[:4] == ['ip', '-4', 'route', 'del']])

    def test_ipv6_only_where_unifi_turns_it_on(self):
        self.assertNotIn('targets6', self.wan_plan().wans[0])
        for i in self.u['interfaces']:
            if i['identification']['id'] in ('eth5', 'eth6.832'):
                i['addresses'].append({'type': 'dynamic', 'version': 'v6', 'origin': 'dhcp'})
        plan = self.wan_plan()
        self.assertEqual([w['targets6'] for w in plan.wans], [wan.FALLBACK6, wan.FALLBACK6])
        self.assertTrue(any('NAT66' in w for w in plan.warnings))
        self.monitors({'id': 'eth6.832-0', 'type': 'icmp', 'target': 'check.example.net'})
        self.assertEqual(self.wan_plan().wans[0]['targets6'], ['check.example.net'])
        self.monitors({'id': 'eth6.832-0', 'type': 'icmp', 'target': '192.0.2.7'})  # says nothing about IPv6
        self.assertEqual(self.wan_plan().wans[0]['targets6'], wan.FALLBACK6)

    def test_ipv6_fails_over_on_its_own(self):
        self.calls, down, logs = [], set(), []

        def fake_run(cmd, check=True, stdin=None):
            self.calls.append(cmd)
            out, code = '', 0
            if cmd[:2] == ['ip', '-j'] and cmd[3:5] == ['route', 'show']:
                out = json.dumps([{'dst': 'default', 'gateway': 'fe80::1' if cmd[2] == '-6' else '198.51.100.1',
                                   'protocol': 'ra'}])
            if cmd[0] == 'ping':
                code = int((cmd[cmd.index('-I') + 1], cmd[-1]) in down)
            return types.SimpleNamespace(returncode=code, stdout=out, stderr='')

        wans = [{'dev': d, 'targets': ['192.0.2.1'], 'targets6': ['2001:db8::1']} for d in ('wan0', 'backup')]
        with mock.patch.object(net, 'run', fake_run), \
                mock.patch.object(net, 'live', return_value={'wan0': {'v6': ['2001:db8:1::2/64']}}):
            monitor = wan.Monitor(logs.append)
            monitor.run(wans)
            self.assertIn(['ip', '-6', 'route', 'replace', '::/1', 'via', 'fe80::1', 'dev', 'wan0', 'metric', '77',
                           'proto', '99'], self.calls)
            down.add(('wan0', '2001:db8::1'))
            for _ in range(wan.DOWN_AFTER):
                self.calls.clear()
                monitor.run(wans)
            self.assertEqual({c[c.index('dev') + 1] for c in self.calls if c[:4] == ['ip', '-6', 'route', 'replace']},
                             {'backup'})
            self.assertEqual({c[c.index('dev') + 1] for c in self.calls if c[:3] == ['ip', 'route', 'replace']},
                             {'wan0'})  # IPv4 still goes through the first WAN
            self.assertIn(['conntrack', '-D', '-f', 'ipv6', '--reply-dst', '2001:db8:1::2'], self.calls)
            self.assertIn('WAN wan0 is down for IPv6', logs)
            self.calls.clear()
            monitor.run([])  # failover turned off: both versions go back to the system
        self.assertEqual([c for c in self.calls if 'del' in c][-1][:5], ['ip', '-6', 'route', 'del', '8000::/1'])

    def test_ipv6_failover_routes_survive_reconcile(self):
        calls = []

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            out = '[]'
            if cmd[:4] == ['ip', '-j', '-6', 'route']:
                out = json.dumps([{'dst': d, 'metric': 77} for d in wan.HALVES6])
            return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

        with mock.patch.object(net, 'run', fake_run):
            net.reconcile([], [], {}, lambda m: None)
        self.assertFalse([c for c in calls if c[:4] == ['ip', '-6', 'route', 'del']])

    def test_a_dns_answer_keeps_a_link_up_when_the_pings_are_lost(self):
        monitor = self.monitor()
        self.dead.update(('wan0', 'backup'))  # no ping comes back
        wans = [{'dev': 'wan0', 'targets': ['192.0.2.1'], 'dns': [['192.0.2.53', 'example.org']]},
                {'dev': 'backup', 'targets': ['192.0.2.1'], 'dns': []}]
        asked = []

        def answers(dev, server, domain):
            asked.append((dev, server, domain))
            return dev == 'wan0'

        with mock.patch.object(wan, 'dns_ok', answers):
            for _ in range(wan.DOWN_AFTER):
                self.calls.clear()
                monitor.run(wans)
        self.assertEqual(asked[0], ('wan0', '192.0.2.53', 'example.org'))
        self.assertEqual(self.routed(), ['wan0', 'wan0'])  # wan0 stayed up, backup went down
        self.assertEqual([a[0] for a in asked], ['wan0'] * wan.DOWN_AFTER)  # the link without a DNS check is not asked

    @staticmethod
    def dns_reply(query, rcode=0, answers=1, ident=None, flags=0x8000):
        ident = struct.unpack('>H', query[:2])[0] if ident is None else ident
        return struct.pack('>HHHHHH', ident, flags | rcode, 1, answers, 0, 0) + query[12:]

    def ask_dns(self, reply, server='192.0.2.53', peer='192.0.2.53'):
        sent = {}

        class Socket:
            def __init__(self, *a):
                sent['opts'] = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def setsockopt(self, level, name, value):
                sent['opts'].append((level, name, value))

            def settimeout(self, value):
                sent['timeout'] = value

            def sendto(self, data, addr):
                sent['query'], sent['addr'] = data, addr

            def recvfrom(self, size):
                if isinstance(reply, Exception):
                    raise reply
                return reply(sent['query']), (peer, 53)

        with mock.patch.object(wan.socket, 'socket', Socket):
            return wan.dns_ok('wan0', server, 'example.org'), sent

    def test_the_dns_query_goes_out_through_the_wan_and_the_answer_is_checked(self):
        ok, sent = self.ask_dns(lambda q: self.dns_reply(q))
        self.assertTrue(ok)
        self.assertEqual(sent['addr'], ('192.0.2.53', 53))
        self.assertIn((wan.socket.SOL_SOCKET, wan.socket.SO_BINDTODEVICE, b'wan0'), sent['opts'])
        self.assertEqual(sent['query'][12:], b'\x07example\x03org\x00\x00\x01\x00\x01')  # an A query for the domain
        for bad in (lambda q: self.dns_reply(q, ident=1 + struct.unpack('>H', q[:2])[0]),  # another question's answer
                    lambda q: self.dns_reply(q, rcode=3),  # NXDOMAIN
                    lambda q: self.dns_reply(q, answers=0),  # nothing resolved
                    lambda q: self.dns_reply(q, flags=0),  # not a response
                    lambda q: b'\x00', OSError('timed out')):
            self.assertFalse(self.ask_dns(bad)[0])
        self.assertFalse(self.ask_dns(lambda q: self.dns_reply(q), peer='192.0.2.99')[0])  # answered by someone else
        self.assertFalse(wan.dns_ok('wan0', '192.0.2.53', 'a' * 64 + '.org'))  # a label too long is not even sent

class GatewaySettings(Base):
    """Gateway > Settings > Advanced: ARP cache timeout, connection tracking timeouts, NTP servers."""

    def test_the_defaults_of_unifi_leave_the_system_alone(self):
        plan = self.plan()
        self.assertEqual(plan.kernel, {})
        self.assertEqual(plan.ntp, [])
        self.assertFalse([k for k in plan.sysctl if 'neigh' in k or 'netfilter' in k])

    def test_a_chosen_arp_cache_timeout_is_set_on_the_networks_and_the_wan(self):
        self.u['system']['arp']['baseReachableTime'] = 45
        plan = self.plan()
        self.assertEqual(plan.kernel['net/ipv4/neigh/br0/base_reachable_time_ms'], '45000')
        self.assertEqual(plan.kernel['net/ipv4/neigh/wan0/base_reachable_time_ms'], '45000')
        self.assertEqual(plan.sysctl['net/ipv4/neigh/br20/base_reachable_time_ms'], '45000')

    def test_an_arp_cache_timeout_that_is_not_a_number_of_seconds_is_left_alone(self):
        for bad in (0, -5, 100000, '45', True, 4.5):
            self.u['system']['arp']['baseReachableTime'] = bad
            plan = self.plan()
            self.assertEqual(plan.kernel, {}, bad)
            self.assertTrue(any('ARP cache timeout' in w for w in plan.warnings), bad)

    def test_only_the_connection_tracking_timeouts_that_differ_are_set(self):
        timeouts = self.u['firewall/settings']['conntrackTimeouts']
        timeouts.update(tcpEstablished=3600, udpStream=60)
        self.assertEqual(self.plan().kernel, {'net/netfilter/nf_conntrack_tcp_timeout_established': '3600',
                                              'net/netfilter/nf_conntrack_udp_timeout_stream': '60'})
        timeouts.update(icmp=-1, other='x', tcpClose=True)
        plan = self.plan()
        self.assertEqual(sorted(plan.kernel), ['net/netfilter/nf_conntrack_tcp_timeout_established',
                                               'net/netfilter/nf_conntrack_udp_timeout_stream'])
        self.assertEqual(len([w for w in plan.warnings if 'connection tracking timeout' in w]), 3)

    def test_every_timeout_of_unifi_has_a_kernel_setting(self):
        self.assertEqual(set(gwsettings.TIMEOUTS), set(self.u['firewall/settings']['conntrackTimeouts']))

    def test_ntp_servers_chosen_in_unifi(self):
        conf = self.u['services']['ntpClient']
        conf['ntpServers'] = ['ntp.example.org', '192.0.2.5']
        self.assertEqual(self.plan().ntp, ['ntp.example.org', '192.0.2.5'])
        for bad in (['ntp.example.org', '-oProxy'], ['a b'], [5], ['x.example.org'] * 9):
            conf['ntpServers'] = bad
            plan = self.plan()
            self.assertEqual(plan.ntp, [], bad)
            self.assertTrue(any('NTP servers not applied' in w for w in plan.warnings), bad)
        conf.update(enabled=False, ntpServers=['ntp.example.org'])
        plan = self.plan()
        self.assertEqual(plan.ntp, [])
        self.assertTrue(any('NTP is turned off' in w for w in plan.warnings))

    def timesyncd(self, active=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, 'timesyncd.conf.d', '50-tuxgate.conf')
        self.calls = []

        def fake_run(cmd, check=True, stdin=None):
            self.calls.append(cmd)
            return types.SimpleNamespace(returncode=int(cmd[1] == 'is-active' and not active), stdout='', stderr='')

        for p in (mock.patch.object(gwsettings, 'TIMESYNCD_FILE', path), mock.patch.object(net, 'run', fake_run)):
            p.start()
            self.addCleanup(p.stop)
        return path

    def restarts(self):
        return [c for c in self.calls if c[:2] == ['systemctl', 'restart']]

    def test_the_ntp_servers_reach_timesyncd_and_come_off_again(self):
        path, state, logs = self.timesyncd(), {}, []
        old = os.umask(0o077)  # the service runs like this
        self.addCleanup(os.umask, old)
        self.assertEqual(gwsettings.apply_ntp(['ntp.example.org', '192.0.2.5'], state, logs.append), [])
        with open(path) as f:
            self.assertEqual(f.read(), '[Time]\nNTP=ntp.example.org 192.0.2.5\n')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)  # timesyncd runs as its own user
        self.assertTrue(state['ntp'])
        self.assertEqual(len(self.restarts()), 1)
        gwsettings.apply_ntp(['ntp.example.org', '192.0.2.5'], state, logs.append)
        self.assertEqual(len(self.restarts()), 1)  # nothing changed: no restart
        self.assertEqual(gwsettings.apply_ntp([], state, logs.append), [])  # back to UniFi's default servers
        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(self.restarts()), 2)
        self.assertEqual(gwsettings.apply_ntp([], state, logs.append), [])
        self.assertEqual(len(self.restarts()), 2)  # nothing of ours to take off

    def test_another_time_service_is_not_replaced(self):
        path, state = self.timesyncd(active=False), {}
        failed = gwsettings.apply_ntp(['ntp.example.org'], state, lambda m: None)
        self.assertTrue(failed and 'systemd-timesyncd is not the time service' in failed[0])
        self.assertFalse(os.path.exists(path))
        self.assertFalse(state.get('ntp'))


class WanInterfaces(unittest.TestCase):
    """The WANs that UniFi sets up as DHCP or with a fixed address are configured through systemd-networkd."""
    PORTS = {'eth0': 'lan0', 'eth4': 'ens33', 'eth5': 'ens38'}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, 'network')
        os.mkdir(self.dir)
        self.ifupdown = os.path.join(self.tmp.name, 'interfaces')
        self.calls, self.live, self.winner = [], {}, None
        self.networkd, self.startable = 0, True  # exit code of "systemctl is-active systemd-networkd"
        self.lease = True  # the DHCP server answers once networkd reconfigures an interface
        for p in (mock.patch.object(pd, 'NETWORKD_DIR', self.dir), mock.patch.object(wanif, 'NETWORKD_DIRS', (self.dir,)),
                  mock.patch.object(wanif, 'WAIT', 0),
                  mock.patch.object(wanif, 'IFUPDOWN_FILES', (self.ifupdown,)),
                  mock.patch.object(wanif, 'NETPLAN_FILES', ()),
                  mock.patch.object(net, 'live', side_effect=lambda: self.live),
                  mock.patch.object(net, 'run', side_effect=self.fake_run)):
            p.start()
            self.addCleanup(p.stop)

    def fake_run(self, cmd, check=True, stdin=None):
        self.calls.append(cmd)
        code, out = 0, ''
        if cmd[:2] == ['systemctl', 'is-active']:
            code = self.networkd if cmd[-1] == 'systemd-networkd' else 3  # NetworkManager is not running
        elif cmd[:2] == ['systemctl', 'enable'] and self.startable:
            self.networkd = 0
        elif cmd[:2] == ['networkctl', 'reconfigure'] and self.lease:
            for dev in cmd[2:]:
                self.live[dev] = {'v4': ['192.0.2.9/24']}
        elif cmd[:2] == ['networkctl', 'status']:
            ours = os.path.join(self.dir, '50-tuxgate-wan-%s.network' % cmd[-1])
            out = json.dumps({'NetworkFile': self.winner or (ours if os.path.exists(ours) else '')})
        return types.SimpleNamespace(returncode=code, stdout=out, stderr='')

    def udapi(self):
        def eth(uid, address):
            return {'identification': {'id': uid, 'type': 'ethernet'}, 'status': {'enabled': True},
                    'addresses': [address]}
        return {'interfaces': [eth('eth4', {'type': 'dynamic', 'origin': 'dhcp', 'version': 'v4', 'cidr': None}),
                               eth('eth5', {'type': 'static', 'cidr': '10.0.1.254/24', 'version': 'v4'})],
                'services': {'wanFailover': {'enabled': True, 'failoverGroups': [], 'wanInterfaces': [
                    {'interface': 'eth4', 'metric': 1, 'weight': 99}, {'interface': 'eth5', 'metric': 2, 'weight': 1}]}},
                'routes/static': [{'destination': '0.0.0.0/0', 'enabled': True, 'type': 'unicast', 'table': 202,
                                   'nexthops': [{'gateway': '10.0.1.1'}]}]}

    def wanted(self, udapi=None):
        udapi, warnings, cfg = udapi or self.udapi(), [], config(ports=self.PORTS, wan='eth4')
        return wanif.wanted(udapi, cfg, net.IfMap(cfg.ports, udapi['interfaces']), warnings), warnings

    def apply(self, wans, state=None):
        state = {} if state is None else state
        return wanif.apply(wans, state, lambda message: None), state

    def files(self):
        return sorted(os.listdir(self.dir))

    def test_dhcp_and_fixed_wans(self):
        wans, warnings = self.wanted()
        self.assertEqual(wans, [{'dev': 'ens33', 'mode': 'dhcp', 'addrs': [], 'gateway': None, 'metric': 100},
                                {'dev': 'ens38', 'mode': 'static', 'addrs': ['10.0.1.254/24'], 'gateway': '10.0.1.1',
                                 'metric': 200}])  # the route metric follows the priority of UniFi
        self.assertEqual(warnings, [])
        head = '# Generated by tuxgate: do not edit\n[Match]\nName=%s\n\n[Network]\n'
        self.assertEqual(wanif._render(wans[0]), head % 'ens33' + 'DHCP=ipv4\n\n[DHCPv4]\nRouteMetric=100\n')
        self.assertEqual(wanif._render(wans[1]),
                         head % 'ens38' + 'Address=10.0.1.254/24\n\n[Route]\nGateway=10.0.1.1\nMetric=200\n')

    def test_what_is_not_handled_is_reported(self):
        u = self.udapi()
        u['interfaces'][0]['ipv4'] = {'dhcpOptions': [{'optionNumber': 60, 'value': 'vendor'}]}
        u['interfaces'][1]['addresses'].append({'type': 'dynamic', 'origin': 'dhcp', 'version': 'v4', 'cidr': None})
        wans, warnings = self.wanted(u)
        self.assertEqual([w['dev'] for w in wans], ['ens33'])
        self.assertEqual(wans[0]['vendor_class'], 'vendor')
        self.assertEqual(warnings, ['eth5 : DHCP and a fixed address together, WAN settings not applied'])
        u = self.udapi()
        u['routes/static'] = []
        u['interfaces'][0]['identification']['type'] = 'pppoe'  # not handled: left to the system
        wans, warnings = self.wanted(u)
        self.assertEqual([(w['dev'], w['gateway']) for w in wans], [('ens38', None)])
        self.assertEqual(len(warnings), 1)

    def vlan_udapi(self):
        ident = {'id': 'eth5.832', 'type': 'vlan', 'macOverride': '02:AA:BB:CC:DD:EE'}
        return {'interfaces': [
            {'identification': {'id': 'eth5', 'type': 'ethernet'}, 'status': {'enabled': True}},
            {'identification': ident, 'status': {'enabled': True},
             'addresses': [{'type': 'dynamic', 'origin': 'dhcp', 'version': 'v4', 'cidr': None}],
             'ipv4': {'dhcpOptions': [{'optionNumber': 60, 'value': 'arcadyan'},
                                      {'optionNumber': 77, 'value': 'vendor-class'},
                                      {'optionNumber': 90, 'value': '02:00:00:00:00:01'}]},
             'vlan': {'id': 832, 'interface': {'id': 'eth5'}}}],
            'services': {'wanFailover': {'enabled': True, 'failoverGroups': [], 'wanInterfaces': [
                {'interface': 'eth5.832', 'metric': 1, 'weight': 99}]}}}

    def test_a_wan_behind_a_vlan_has_its_mac_and_dhcp_options(self):
        wans, warnings = self.wanted(self.vlan_udapi())
        self.assertEqual(wans, [{'dev': 'ens38.832', 'mode': 'dhcp', 'addrs': [], 'gateway': None, 'metric': 100,
                                 'mac': '02:aa:bb:cc:dd:ee', 'vendor_class': 'arcadyan', 'user_class': 'vendor-class',
                                 'vlan': {'parent': 'ens38', 'vid': 832}}])
        self.assertEqual(warnings, ['eth5.832 : DHCP option 90 is not applied (systemd-networkd cannot send it)'])
        self.assertEqual(wanif._render(wans[0]),
                         '# Generated by tuxgate: do not edit\n[Match]\nName=ens38.832\n\n[Link]\n'
                         'MACAddress=02:aa:bb:cc:dd:ee\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nRouteMetric=100\n'
                         'VendorClassIdentifier=arcadyan\nUserClass=vendor-class\n')

    def test_dhcpv6_is_asked_for_and_the_advertisements_accepted(self):
        u = self.udapi()
        v6 = {'type': 'dynamic', 'origin': 'dhcp', 'version': 'v6', 'cidr': None, 'eui64': False}
        u['interfaces'][0]['addresses'].append(v6)  # eth4: DHCP
        u['interfaces'][1]['addresses'].append(v6)  # eth5: fixed address
        wans, warnings = self.wanted(u)
        self.assertEqual(warnings, [])
        self.assertEqual([w.get('dhcp6') for w in wans], [True, True])
        head = '# Generated by tuxgate: do not edit\n[Match]\nName=%s\n\n[Network]\n'
        self.assertEqual(wanif._render(wans[0]),
                         head % 'ens33' + 'DHCP=yes\nIPv6AcceptRA=yes\n\n[DHCPv4]\nRouteMetric=100\n'
                         '\n[IPv6AcceptRA]\nDHCPv6Client=always\n')
        self.assertEqual(wanif._render(wans[1]), head % 'ens38' + 'DHCP=ipv6\nIPv6AcceptRA=yes\nAddress=10.0.1.254/24\n'
                         '\n[Route]\nGateway=10.0.1.1\nMetric=200\n\n[IPv6AcceptRA]\nDHCPv6Client=always\n')
        static6 = dict(v6, type='static', origin='static', cidr='2001:db8::2/64')  # not handled: no DHCPv6 asked
        u = self.udapi()
        u['interfaces'][0]['addresses'].append(static6)
        self.assertNotIn('dhcp6', self.wanted(u)[0][0])

    def test_networkd_can_read_the_files_whatever_the_umask_of_the_service(self):
        wans, _ = self.wanted()
        old, state = os.umask(0o077), {}  # the service runs with 0077: networkd is another user
        try:
            self.apply(wans, state)
        finally:
            os.umask(old)
        path = os.path.join(self.dir, '50-tuxgate-wan-ens33.network')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        os.chmod(path, 0o600)  # written by an earlier version: the same content is not enough, the mode is put right
        self.calls.clear()
        self.apply(wans, state)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertIn(['networkctl', 'reconfigure', 'ens33', 'ens38'], self.calls)  # and networkd reads it again
        folder = os.path.join(self.dir, 'x.network.d')
        old = os.umask(0o077)
        try:
            pd._write(os.path.join(folder, '50-tuxgate-pd.conf'), 'x')
        finally:
            os.umask(old)
        self.assertEqual((os.stat(folder).st_mode & 0o777, os.stat(os.path.join(folder, '50-tuxgate-pd.conf')).st_mode
                          & 0o777), (0o755, 0o644))

    def test_a_dhcpv6_wan_without_a_global_address_is_reported(self):
        wans, _ = self.wanted()
        wans[0]['dhcp6'] = True
        message = ('ens33: set up as DHCPv6 in UniFi but it has no global IPv6 address: check that a DHCPv6 server '
                   'answers on this network')
        self.assertEqual(wanif.no_address(wans, {'ens33': {'v4': ['192.0.2.5/24'], 'v6': []},
                                                 'ens38': {'v4': ['10.0.1.254/24']}}), [message])
        self.assertEqual(wanif.no_address(wans, {'ens33': {'v4': ['192.0.2.5/24'], 'v6': ['2001:db8::5/128']},
                                                 'ens38': {'v4': ['10.0.1.254/24']}}), [])
        failed, _ = self.apply(wans)  # the fake DHCP server gives an IPv4 lease only
        self.assertEqual(failed, [message])

    def test_a_mac_or_an_option_that_could_break_the_file_is_not_applied(self):
        u = self.vlan_udapi()
        u['interfaces'][1]['identification']['macOverride'] = '01:aa:bb:cc:dd:ee'  # a multicast address
        u['interfaces'][1]['ipv4']['dhcpOptions'] = [{'optionNumber': 60, 'value': 'x\n[Route]\nGateway=1.1.1.1'}]
        wans, warnings = self.wanted(u)
        self.assertEqual([w for w in wans[0] if w in ('mac', 'vendor_class', 'user_class')], [])
        self.assertEqual(len(warnings), 2)
        u['interfaces'][1]['vlan']['id'] = 5000
        wans, warnings = self.wanted(u)
        self.assertEqual(wans, [])
        self.assertIn('VLAN WAN without a usable VLAN id or parent port', warnings[-1])

    def test_the_files_are_written_and_networkd_reloaded(self):
        wans, _ = self.wanted()
        failed, state = self.apply(wans)
        self.assertEqual(failed, [])
        self.assertEqual(self.files(), ['50-tuxgate-wan-ens33.network', '50-tuxgate-wan-ens38.network'])
        self.assertEqual(state['wanif'], [os.path.join(self.dir, f) for f in self.files()])
        self.assertIn(['networkctl', 'reconfigure', 'ens33', 'ens38'], self.calls)
        self.calls.clear()
        self.assertEqual(self.apply(wans, state)[0], [])  # nothing changed: networkd is left alone
        self.assertNotIn(['networkctl', 'reload'], self.calls)

    def test_a_wan_managed_by_something_else_is_left_alone(self):
        wans, _ = self.wanted()
        with open(self.ifupdown, 'w') as f:
            f.write('auto lo\n# ens38 is not here\nallow-hotplug ens33\niface ens33 inet dhcp\n')
        failed, _ = self.apply(wans)
        self.assertEqual(failed[0], 'ens33: managed by ifupdown, left as it is')
        self.assertEqual(len(failed), 2)  # and it has no address: ifupdown gave none
        self.assertEqual(self.files(), ['50-tuxgate-wan-ens38.network'])
        os.unlink(self.ifupdown)
        with open(os.path.join(self.dir, '10-mine.network'), 'w') as f:
            f.write('[Match]\nName=en*\n\n[Network]\nDHCP=yes\n')
        self.assertEqual(self.apply(wans)[0][0], 'ens33: managed by systemd-networkd (10-mine.network), left as it is')
        with open(os.path.join(self.dir, '10-mine.network'), 'w') as f:
            f.write('[Match]\nName=eth*\n')
        self.assertEqual(self.apply(wans)[0], [])

    def test_an_address_set_by_hand_is_not_taken_over(self):
        wans, _ = self.wanted()
        self.live = {'ens33': {'v4': ['192.0.2.5/24']}}
        failed, state = self.apply(wans)
        self.assertEqual(failed, ['ens33: managed by something else (it already has an address), left as it is'])
        self.assertEqual(self.files(), ['50-tuxgate-wan-ens38.network'])
        self.live = {'ens33': {'v4': ['192.0.2.5/24']}, 'ens38': {'v4': ['10.0.1.254/24']}}
        self.assertEqual(self.apply(wans, state)[0], failed)  # ens38 carries the address of our own file: still ours

    def test_networkd_is_started_when_needed(self):
        wans, _ = self.wanted()
        self.networkd = 3
        failed, _ = self.apply(wans)
        self.assertEqual(failed, [])
        self.assertIn(['systemctl', 'enable', '--now', 'systemd-networkd'], self.calls)

    def test_nothing_is_written_when_networkd_cannot_run(self):
        wans, _ = self.wanted()
        self.networkd, self.startable = 3, False
        failed, state = self.apply(wans)
        self.assertEqual(failed[0], 'systemd-networkd cannot be started, the WAN settings are not applied')
        self.assertEqual(len(failed), 2)  # and the DHCP WAN has no address
        self.assertEqual((self.files(), state['wanif']), ([], []))

    def test_a_dhcp_wan_without_an_address_is_reported(self):
        wans, _ = self.wanted()
        self.lease = False  # nobody answers
        failed, _ = self.apply(wans)
        self.assertEqual(failed, ['ens33: set up as DHCP in UniFi but it has no IPv4 address: check the cable, the '
                                  'DHCP server and what configures this interface'])  # the fixed WAN has its address
        self.assertEqual(wanif.no_address(wans, {'ens33': {'v4': ['192.0.2.5/24']}}), [])

    def test_the_lease_is_waited_for(self):
        wans, _ = self.wanted()
        self.lease = False
        polls = []

        def late_lease(seconds):
            polls.append(seconds)
            self.live['ens33'] = {'v4': ['192.0.2.9/24']}
        with mock.patch.object(wanif, 'WAIT', 5), mock.patch.object(wanif.time, 'sleep', side_effect=late_lease):
            failed, _ = self.apply(wans)
        self.assertEqual((failed, polls), ([], [0.5]))

    def test_a_file_of_someone_else_that_wins_is_reported(self):
        wans, _ = self.wanted()
        self.winner = '/etc/systemd/network/05-other.network'
        failed, _ = self.apply(wans)
        self.assertEqual(len(failed), 2)
        self.assertIn('another systemd-networkd file is used for it', failed[0])

    def test_the_files_are_removed_with_the_wan_and_at_teardown(self):
        wans, _ = self.wanted()
        _, state = self.apply(wans)
        self.assertEqual(self.apply(wans[:1], state)[0], [])
        self.assertEqual(self.files(), ['50-tuxgate-wan-ens33.network'])
        wanif.remove(state, lambda message: None)
        self.assertEqual((self.files(), state['wanif']), ([], []))


class SecondWanHealth(unittest.TestCase):
    """The controller shows a WAN as online only when `uptime_stats` has an entry with an uptime for it."""
    PORTS = [{'ifname': 'eth0', 'name': 'LAN', 'type': 'lan', 'realif': 'lan0'},
             {'ifname': 'eth4', 'name': 'WAN', 'type': 'wan', 'realif': 'ens33'},
             {'ifname': 'eth5', 'name': 'WAN2', 'type': 'wan', 'realif': 'ens38'}]

    def payload(self, wan2_ip='192.168.1.133'):
        monitor = {'target': '1.1.1.1', 'type': 'icmp', 'availability': 100.0, 'latency_average': 7}
        return {'uptime_stats': {'WAN': {'uptime': 500, 'monitors': [monitor], 'alerting_monitors': [monitor]}},
                'if_table': [{'name': 'eth4', 'ip': '10.0.0.5', 'gateways': ['10.0.0.1'], 'nameservers': ['9.9.9.9']},
                             {'name': 'eth5', 'ip': wan2_ip}],
                'network_table': [{'name': 'eth4'}, {'name': 'eth5'}]}

    def add(self, payload, seen):
        calls = []

        def measure(dev, target):
            calls.append((dev, target))
            return seen
        wanhealth.add(payload, self.PORTS, measure, lambda: 1234, self.read6)
        return calls

    @staticmethod
    def read6(dev):
        return {'ens38': ['2001:db8:0:1::5/64']}.get(dev, [])

    def test_the_ipv6_address_of_a_wan_is_given_to_the_controller(self):
        p = self.payload()
        self.add(p, {'latency': 6.8, 'loss': 0.0, 'gateway': None})
        self.assertEqual(p['if_table'][1]['ipv6'], ['2001:db8:0:1::5'])  # without the prefix length, as for a LAN
        self.assertEqual(p['network_table'][1]['addresses'], ['2001:db8:0:1::5/64'])
        self.assertNotIn('ipv6', p['if_table'][0])  # the first WAN has none
        self.assertNotIn('addresses', p['network_table'][0])
        self.add(p, {'latency': 6.8, 'loss': 0.0, 'gateway': None})  # the next inform: no duplicate
        self.assertEqual(p['network_table'][1]['addresses'], ['2001:db8:0:1::5/64'])

    def test_the_ipv6_address_of_a_lan_and_of_a_vlan_network_is_given_too(self):
        p = {'uptime_stats': {'WAN': {}}, 'if_table': [{'name': 'eth0', 'ip': '192.168.10.1'}, {'name': 'eth4'}],
             'network_table': [{'name': 'eth0', 'addresses': ['192.168.10.1/24']}, {'name': 'br0.20'}, {'name': 'br9'}]}
        ports = [dict(self.PORTS[0], realif='br0')] + self.PORTS[1:]  # the LAN port is the bridge
        read = {'br0': ['fd00:10::1/64'], 'br0.20': ['fd00:20::1/64']}
        wanhealth.add(p, ports, lambda *a: self.fail('measured'), lambda: 1, lambda dev: read.get(dev, []))
        self.assertEqual(p['if_table'][0]['ipv6'], ['fd00:10::1'])
        self.assertNotIn('ipv6', p['if_table'][1])
        self.assertEqual(p['network_table'][0]['addresses'], ['192.168.10.1/24', 'fd00:10::1/64'])  # after the IPv4
        self.assertEqual(p['network_table'][1]['addresses'], ['fd00:20::1/64'])  # named after its own interface
        self.assertNotIn('addresses', p['network_table'][2])  # no address, nothing added

    def test_only_the_stable_global_addresses_are_read(self):
        info = [{'local': '2001:db8:0:1::5', 'prefixlen': 64, 'scope': 'global', 'mngtmpaddr': True},
                {'local': '2001:db8:0:1:aaaa::1', 'prefixlen': 64, 'scope': 'global', 'temporary': True},
                {'local': '2001:db8:0:9::1', 'prefixlen': 64, 'scope': 'global', 'deprecated': True},
                {'local': '2001:db8:0:8::1', 'prefixlen': 64, 'scope': 'global', 'tentative': True},
                {'local': 'fe80::1', 'prefixlen': 64, 'scope': 'link'}]
        out = types.SimpleNamespace(stdout=json.dumps([{'ifname': 'ens38', 'addr_info': info}]))
        with mock.patch.object(wanhealth.subprocess, 'run', return_value=out) as run:
            self.assertEqual(wanhealth.global_v6('ens38'), ['2001:db8:0:1::5/64'])
            self.assertEqual(run.call_args[0][0][:5], ['ip', '-j', '-6', 'addr', 'show'])
        with mock.patch.object(wanhealth.subprocess, 'run', side_effect=OSError('no ip')):
            self.assertEqual(wanhealth.global_v6('ens38'), [])

    def test_a_second_wan_that_answers_is_online(self):
        p = self.payload()
        calls = self.add(p, {'latency': 6.8, 'loss': 0.0, 'gateway': '192.168.0.254'})
        self.assertEqual(calls, [('ens38', '1.1.1.1')])  # the ping leaves through the interface of that WAN
        wan2 = p['uptime_stats']['WAN2']
        self.assertEqual((wan2['uptime'], wan2['availability'], wan2['latency_average']), (1234, 100.0, 7))
        self.assertEqual(wan2['alerting_monitors'][0]['target'], '1.1.1.1')
        self.assertEqual(p['uptime_stats']['WAN']['uptime'], 500)  # the first WAN is left as the emulator made it
        self.assertEqual((p['if_table'][1]['gateways'], p['if_table'][1]['nameservers'], p['if_table'][1]['latency']),
                         (['192.168.0.254'], ['9.9.9.9'], 7))
        self.assertEqual(p['network_table'][1]['gateways'], ['192.168.0.254'])

    def test_a_second_wan_that_does_not_answer_has_no_availability(self):
        p = self.payload()
        self.add(p, {'latency': 0.0, 'loss': 100.0, 'gateway': None})
        wan2 = p['uptime_stats']['WAN2']
        self.assertEqual((wan2['uptime'], wan2['availability'], wan2['latency_average']), (1234, 0, 0))
        self.assertNotIn('gateways', p['if_table'][1])

    def test_a_second_wan_without_an_address_is_not_measured(self):
        p = self.payload(wan2_ip='')
        self.assertEqual(self.add(p, {'latency': 5.0, 'loss': 0.0, 'gateway': None}), [])
        self.assertEqual(p['uptime_stats']['WAN2']['uptime'], 0)

    def test_nothing_changes_with_one_wan(self):
        p = self.payload()
        wanhealth.add(p, self.PORTS[:2], lambda *a: self.fail('measured'), lambda: 1, self.read6)
        self.assertEqual(list(p['uptime_stats']), ['WAN'])
        p = {'if_table': []}  # a gateway that sends no uptime_stats (the classic USG models)
        wanhealth.add(p, self.PORTS, lambda *a: self.fail('measured'), lambda: 1, self.read6)
        self.assertEqual(p, {'if_table': []})

    def test_a_wan_is_measured_once_a_minute(self):
        now, calls = [0.0], []
        cache = wanhealth.Cache(lambda dev, target: calls.append(dev) or {'latency': 1.0}, lambda: now[0])
        cache('ens38', 'x'), cache('ens38', 'x')
        now[0] = wanhealth.EVERY - 1
        cache('ens38', 'x')
        self.assertEqual(calls, ['ens38'])
        now[0] = wanhealth.EVERY
        cache('ens38', 'x'), cache('ens33', 'x')
        self.assertEqual(calls, ['ens38', 'ens38', 'ens33'])

    def test_the_measure_reads_ping_and_the_route(self):
        pinged, blocked = [], []

        def fake(cmd, **kw):
            if cmd[0] == 'ping':
                self.assertEqual(cmd[-3:-1], ['-I', 'ens38'])
                pinged.append(cmd[-1])
                if cmd[-1] in blocked:
                    return types.SimpleNamespace(stdout='2 packets transmitted, 0 received, 100% packet loss\n')
                out = '2 packets transmitted, 2 received, 0% packet loss, time 1002ms\n' \
                      'rtt min/avg/max/mdev = 6.782/6.874/6.967/0.092 ms\n'
            else:
                out = json.dumps([{'dst': 'default', 'gateway': '192.168.0.254', 'metric': 200}])
            return types.SimpleNamespace(stdout=out)
        with mock.patch.object(wanhealth.subprocess, 'run', side_effect=fake):
            self.assertEqual(wanhealth.probe('ens38', 'host.example'),
                             {'latency': 6.874, 'loss': 0.0, 'gateway': '192.168.0.254'})
            self.assertEqual(pinged, ['host.example'])  # the gateway is not pinged when the target answers
            blocked.append('host.example')  # a target that filters pings: the gateway shows the link works
            self.assertEqual(wanhealth.probe('ens38', 'host.example')['latency'], 6.874)
            self.assertEqual(pinged[1:], ['host.example', '192.168.0.254'])
            blocked.append('192.168.0.254')  # nothing answers: the WAN is not reachable
            self.assertEqual(wanhealth.probe('ens38', 'host.example')['latency'], 0.0)
        with mock.patch.object(wanhealth.subprocess, 'run', side_effect=OSError('no ping')):
            self.assertEqual(wanhealth.probe('ens38', '1.1.1.1')['latency'], 0.0)


class ContentFilteringCapability(unittest.TestCase):
    def test_declared_to_the_controller(self):
        payload = {'udapi_version': {'versionDetail': {'interfaces': 40}}}
        dnsfilter.declare(payload)
        self.assertEqual(payload['udapi_version']['versionDetail'], {'interfaces': 40, 'services/utm': 5})
        classic = {'if_table': []}  # a USG has no udapi_version
        dnsfilter.declare(classic)
        self.assertEqual(classic, {'if_table': []})


class InternetProvider(unittest.TestCase):
    ANSWER = b'{"ip": "203.0.113.7", "city": "Lyon", "org": "AS3215 Orange S.A."}'

    def test_the_service_of_unifi_gateways_comes_first(self):
        body = (b'{"address": "203.0.113.7", "continent_code": "EU", "country_code": "FR", "country_name": "France",'
                b' "city": "Lyon", "latitude": 45.7, "longitude": 4.8, "accuracy": 5, "asn": 3215,'
                b' "organization": "Orange", "timezone": "Europe/Paris", "isp": "Orange", "other": "x"}')
        entry = isp.parse_ubiquiti(body)
        self.assertEqual((entry['isp_name'], entry['asn'], entry['latitude'], entry['address'], 'other' in entry),
                         ('Orange', 3215, 45.7, '203.0.113.7', False))
        for bad in (b'', b'[]', b'{}', b'{"isp": 3}', b'{"isp": "x", "address": "nonsense"}'):
            self.assertIsNone(isp.parse_ubiquiti(bad), bad)
        asked = []
        answers = {'geo.svc.ui.com': body, 'ipinfo.io': self.ANSWER}
        self.assertEqual(isp.lookup('ens2', (), lambda dev, host, path, servers: asked.append(host) or answers[host])['isp_name'],
                         'Orange')
        self.assertEqual(asked, ['geo.svc.ui.com'])
        answers['geo.svc.ui.com'] = None  # unreachable or closed: the other service answers
        self.assertEqual(isp.lookup('ens2', (), lambda dev, host, path, servers: answers[host])['isp_name'], 'Orange S.A.')

    def test_the_dns_servers_of_unifi_resolve_the_service(self):
        config = json.dumps({'udapi': {'system': {'dnsServers': [
            {'type': 'static', 'address': '8.8.8.8', 'interface': 'eth4'}, {'address': '2001:db8::1', 'interface': 'eth4'},
            {'address': '1.1.1.1', 'interface': 'eth5.832'}, {'type': 'dynamic'}]}}})
        self.assertEqual(isp.wan_dns(config), {'eth4': ['8.8.8.8'], 'eth5': ['1.1.1.1']})
        for bad in ('', '[]', '{"udapi": {}}'):
            self.assertEqual(isp.wan_dns(bad), {}, bad)
        name = b'\x03geo\x03svc\x00'
        answer = (struct.pack('>HHHHHH', 1, 0x8180, 1, 2, 0, 0) + name + struct.pack('>HH', 1, 1)
                  + b'\xc0\x0c' + struct.pack('>HHIH', 5, 1, 60, 2) + b'\xc0\x0c'  # an alias first
                  + b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + bytes([203, 0, 113, 7]))
        self.assertEqual(isp.first_address(answer), '203.0.113.7')
        self.assertIsNone(isp.first_address(answer[:20]))
        asked = []
        query = lambda dev, server, host: asked.append(server) or (answer if server == 'b' else None)
        self.assertEqual(isp.resolve('ens2', ['a', 'b'], 'geo.svc', query), '203.0.113.7')
        self.assertEqual(asked, ['a', 'b'])

    def test_other_dns_servers_are_asked_at_once(self):
        asked = []
        cache = isp.Providers(lambda dev, servers: asked.append(servers) or {'isp_name': 'a'}, lambda: 0,
                              lambda work: work())
        cache('ens2')
        cache('ens2')
        cache('ens2', ['8.8.8.8'])
        self.assertEqual(asked, [(), ('8.8.8.8',)])

    def test_answer_of_the_lookup_service(self):
        self.assertEqual(isp.parse_ipinfo(self.ANSWER), {'isp_name': 'Orange S.A.', 'isp_organization': 'Orange S.A.',
                                                  'asn': 3215, 'city': 'Lyon', 'address': '203.0.113.7'})
        for bad in (b'', b'[]', b'{}', b'{"org": 3}', b'{"org": "AS3215 x", "ip": "nonsense"}'):
            self.assertIsNone(isp.parse_ipinfo(bad), bad)

    def test_each_wan_gets_its_own_provider(self):
        ports = [{'name': 'LAN', 'type': 'lan', 'realif': 'ens1'}, {'name': 'WAN', 'type': 'wan', 'realif': 'ens2'},
                 {'name': 'WAN2', 'type': 'wan', 'realif': 'ens3'}]
        payload = {}
        isp.add(payload, ports, lambda dev, servers: {'isp_name': dev}, ['ens2.832', 'ens3'])
        self.assertEqual(payload['geo_info'], {'WAN': {'isp_name': 'ens2.832'}, 'WAN2': {'isp_name': 'ens3'}})

    def test_no_route_no_question_and_a_name_set_by_hand_stays(self):
        ports = [{'name': 'WAN', 'type': 'wan', 'realif': 'ens2'}, {'name': 'WAN2', 'type': 'wan', 'realif': 'ens3'}]
        payload, asked = {'geo_info': {'WAN': {'isp_name': 'mine'}}}, []
        isp.add(payload, ports, lambda dev, servers: asked.append(dev) or {'isp_name': 'found'}, ['ens2'])
        self.assertEqual((asked, payload['geo_info']), (['ens2'], {'WAN': {'isp_name': 'mine'}}))

    def test_answers_are_kept_and_failures_retried_later(self):
        now, answers, asked = [0], [{'isp_name': 'a'}, None, {'isp_name': 'b'}], []
        cache = isp.Providers(lambda dev, servers: asked.append(dev) or answers.pop(0), lambda: now[0], lambda work: work())
        cache('ens2')
        self.assertEqual(cache('ens2'), {'isp_name': 'a'})
        self.assertEqual(len(asked), 1)
        now[0] = isp.EVERY
        cache('ens2')  # fails: the previous answer stays
        self.assertEqual(cache('ens2'), {'isp_name': 'a'})
        now[0] += isp.RETRY
        cache('ens2')
        self.assertEqual((cache('ens2'), len(asked)), ({'isp_name': 'b'}, 3))

    def test_speed_test_result_is_written_only_when_complete(self):
        with tempfile.TemporaryDirectory() as d:
            path, log, ran = os.path.join(d, 'speedtest.json'), [], []

            def child(code, *steps):
                def popen(cmd, **k):
                    ran.append(cmd)
                    return mock.Mock(stdout=[s + '\n' for s in steps], wait=lambda: code)
                return popen
            steps = ('{"server": {"sponsor": "ISP"}, "ping": 3}', '{"download": 9e8}', '{"upload": 1e8}')
            progress = {}
            result = isp.run_speedtest(path, log.append, 'ens3', 'eth5', progress, child(0, *steps))
            self.assertEqual((result['upload'], progress['server']['sponsor'], ran[0][-1]), (1e8, 'ISP', 'ens3'))
            for broken in (child(1), child(0, 'nonsense'), child(0, *steps[:2]), child(0, *steps[:2], '{"upload": 0}')):
                self.assertIsNone(isp.run_speedtest(path, log.append, 'ens2', 'eth4', {}, broken))
            self.assertEqual(isp.last_tested(path), 'eth5')
            self.assertEqual(os.listdir(d), ['speedtest.json'])

    def test_the_wan_asked_for_is_the_one_measured(self):
        ports = [{'ifname': 'eth4', 'type': 'wan', 'realif': 'ens2'}, {'ifname': 'eth5', 'type': 'wan', 'realif': 'ens3'}]
        routed = ['ens3', 'ens2.832']  # the default route prefers the second WAN
        self.assertEqual(isp.target(ports, routed, 'eth4'), ('ens2.832', 'eth4'))
        self.assertEqual(isp.target(ports, routed), ('ens3', 'eth5'))
        self.assertEqual(isp.target(ports, [], 'eth4'), ('ens2', 'eth4'))
        self.assertIsNone(isp.target(ports, [], None))
        self.assertIsNone(isp.target(ports, routed, 'eth9'))

    def test_the_controller_follows_a_test(self):
        jobs, fail, current = [], [False], {}

        def work(path, log, dev, wan, progress):
            current['progress'] = progress
            if fail[0]:
                return None
            progress.update(download=900e6, upload=100e6)
            return {'download': 900e6, 'upload': 100e6, 'ping': 3.4}
        test = isp.SpeedTest('nothing', lambda m: None, jobs.append, work)

        def inform():
            payload = {'speedtest-status': {'status_summary': 2}}
            isp.describe(payload, test)
            return payload['speedtest-status']
        self.assertEqual(inform(), {'status_summary': 2})  # nothing known yet
        test('ens2', 'eth4')
        self.assertEqual((inform()['interface_name'], inform()['status_summary'], 'server' in inform()),
                         ('eth4', 1, False))
        test.progress.update(server={'sponsor': 'ISP', 'country': 'France', 'url': 'http://h:8080/speedtest/upload.php'},
                             ping=12.3)
        status = inform()
        self.assertEqual((status['server']['provider'], status['server']['provider_url'], status['latency']),
                         ('ISP', 'http://h:8080', 12))
        self.assertNotIn('download-progress', status)
        jobs.pop()()
        first, second = inform(), inform()
        self.assertEqual((first['status_summary'], first['download-progress'][0]['records'][0][1],
                          'upload-progress' in first), (1, 90000, False))
        self.assertEqual((second['status_summary'], second['upload-progress'][0]['records'][0][1], second['xput_upload']),
                         (2, 10000, 100.0))
        self.assertNotIn('download-progress', second)  # the window would drop the upload sample
        test('ens2', 'eth4')
        self.assertNotIn('download-progress', inform())  # the samples of the previous test are not replayed
        fail[0] = True
        jobs.pop()()
        self.assertEqual(inform()['status_summary'], 3)

    def test_one_speed_test_at_a_time(self):
        jobs, done, log = [], [], []
        test = isp.SpeedTest('nothing', log.append, jobs.append,
                             lambda path, log, dev, wan, progress: done.append(wan) or {'ok': 1})
        test('ens2', 'eth4')
        test('ens3', 'eth5')
        self.assertEqual((len(jobs), log, test.wan), (1, ['Speed test already running'], 'eth4'))
        jobs[0]()
        test('ens3', 'eth5')
        self.assertEqual((len(jobs), done, test.wan), (2, ['eth4'], 'eth5'))


UFW_ACTIVE = 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n'
IPTABLES_SAVE = ('*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:ufw-user-input - [0:0]\n'
                 '-A INPUT -j ufw-user-input\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n'
                 '-A INPUT -p tcp --dport 8080 -j ACCEPT\n-A DOCKER-USER -j RETURN\nCOMMIT\n')


class Coexistence(unittest.TestCase):
    """ufw, firewalld and iptables rules beside the UniFi firewall: detected, and `enable` refuses the ones that
    change what the rules mean. Outputs are fixtures, nothing is read from the machine."""

    def detect(self, ufw=None, firewalld=None, iptables=None, ip6tables=None):
        outputs = {'ufw': ufw, 'systemctl': firewalld, 'iptables-save': iptables, 'ip6tables-save': ip6tables}

        def fake_run(cmd, check=True, stdin=None):
            out = outputs[cmd[0]]
            if out is None:
                raise FileNotFoundError(cmd[0])  # the command is not installed
            return types.SimpleNamespace(returncode=0 if out[0] else 3, stdout=out[1], stderr='')

        with mock.patch.object(net, 'run', fake_run):
            return coexist.detect()

    def test_nothing_else_on_the_machine(self):
        self.assertEqual(self.detect(), [])
        self.assertEqual(self.detect(ufw=(True, 'Status: inactive\n'), firewalld=(False, 'inactive\n'),
                                     iptables=(True, '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n')), [])

    def test_ufw_and_firewalld_are_found_and_refused(self):
        found = self.detect(ufw=(True, UFW_ACTIVE), firewalld=(True, 'active\n'))
        self.assertEqual([(k, refused) for k, refused, _ in found], [('ufw', True), ('firewalld', True)])
        message = coexist.refusal(found)
        self.assertIn('ufw and firewalld', message)
        self.assertIn('sudo ufw disable', message)
        self.assertIn('--allow-other-firewall', message)

    def test_iptables_rules_are_reported_but_do_not_stop_enable(self):
        found = self.detect(iptables=(True, IPTABLES_SAVE), ip6tables=(True, '*filter\n-A INPUT -j DROP\nCOMMIT\n'))
        self.assertEqual(len(found), 1)
        kind, refused, message = found[0]
        self.assertEqual((kind, refused), ('iptables', False))
        self.assertIn('3 iptables rule(s)', message)  # the ufw-* chain is not counted: ufw reports itself
        self.assertIsNone(coexist.refusal(found))

    def test_enable_stops_before_touching_anything(self):
        plan = mock.Mock(dnsmasq='', describe=lambda: 'plan', validate=lambda d: None, nft='', links=[])
        cfg = types.SimpleNamespace(state_dir='/x', ports={'eth0': 'lan0'}, lan='eth0',
                                    path_in_state=lambda n: '/x/' + n)
        found = [('ufw', True, 'ufw is active')]
        patches = [mock.patch.object(cli, 'Config', return_value=cfg), mock.patch.object(cli, 'log'),
                   mock.patch.object(cli, 'current_plan', return_value=('raw', plan)),
                   mock.patch.object(cli, 'foreign_firewalls', return_value=[]),
                   mock.patch.object(cli, 'resolver_conflict', return_value=None),
                   mock.patch.object(coexist, 'detect', return_value=found),
                   mock.patch.object(cli, 'systemctl'), mock.patch.object(cli, 'set_mode')]
        started = [p.start() for p in patches]
        self.addCleanup(mock.patch.stopall)
        with mock.patch.object(cli, 'Engine') as engine_class:
            with self.assertRaises(SystemExit) as stop:
                cli.cmd_enable(types.SimpleNamespace(yes=True, allow_other_firewall=False, disable_ufw=False))
            self.assertIn('ufw', str(stop.exception))
            self.assertIn('--disable-ufw', str(stop.exception))  # the way out is named
            engine_class.assert_not_called()
            started[-2].assert_not_called()  # systemctl
            engine_class.return_value.apply.return_value = True
            with mock.patch.object(cli, 'set_lan_realif'), self.assertRaises(SystemExit) as done:
                cli.cmd_enable(types.SimpleNamespace(yes=True, allow_other_firewall=True,
                                                     disable_ufw=False))  # accepted explicitly
            self.assertEqual(done.exception.code, 0)
            engine_class.return_value.apply.assert_called_once()

    def ufw(self, applied=True, disable_fails=False, firewalld=False):
        """`enable` and `restore` with a ufw that is active; -> path of the file that remembers it."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, 'ufw.json')
        self.commands = []
        plan = mock.Mock(dnsmasq='', describe=lambda: 'plan', validate=lambda d: None, nft='', links=[])
        cfg = types.SimpleNamespace(state_dir=tmp.name, ports={'eth0': 'lan0'}, lan='eth0',
                                    path_in_state=lambda n: os.path.join(tmp.name, n))
        found = [('ufw', True, 'ufw is active')] + ([('firewalld', True, 'firewalld is active')] if firewalld else [])

        def fake_run(cmd, check=True, stdin=None):
            self.commands.append(cmd)
            bad = disable_fails and cmd[:2] == ['ufw', 'disable']
            return types.SimpleNamespace(returncode=1 if bad else 0, stdout='', stderr='nope' if bad else '')

        patches = [mock.patch.object(cli, 'Config', return_value=cfg), mock.patch.object(cli, 'log'),
                   mock.patch.object(cli, 'current_plan', return_value=('raw', plan)),
                   mock.patch.object(cli, 'foreign_firewalls', return_value=[]),
                   mock.patch.object(cli, 'resolver_conflict', return_value=None),
                   mock.patch.object(coexist, 'detect', return_value=found),
                   mock.patch.object(net, 'run', fake_run), mock.patch.object(cli, 'systemctl'),
                   mock.patch.object(cli, 'set_mode'), mock.patch.object(cli, 'set_lan_realif'),
                   mock.patch.object(cli, 'Engine')]
        started = [p.start() for p in patches]
        self.addCleanup(mock.patch.stopall)
        started[-1].return_value.apply.return_value = applied
        return path

    def enable(self, **kw):
        args = dict(yes=True, allow_other_firewall=False, disable_ufw=True)
        args.update(kw)
        with self.assertRaises(SystemExit) as done:
            cli.cmd_enable(types.SimpleNamespace(**args))
        return done.exception.code

    def test_disable_ufw_turns_it_off_and_remembers(self):
        path = self.ufw()
        self.assertEqual(self.enable(), 0)
        self.assertIn(['ufw', 'disable'], self.commands)
        self.assertTrue(os.path.exists(path))  # what restore needs
        self.assertNotIn(['ufw', '--force', 'enable'], self.commands)

    def test_restore_turns_ufw_on_again_once(self):
        path = self.ufw()
        self.enable()
        with mock.patch.object(cli, 'ask', return_value=True):
            cli.cmd_restore(types.SimpleNamespace(yes=True))
        self.assertEqual(self.commands.count(['ufw', '--force', 'enable']), 1)
        self.assertFalse(os.path.exists(path))
        with mock.patch.object(cli, 'ask', return_value=True):
            cli.cmd_restore(types.SimpleNamespace(yes=True))  # a second restore has nothing to give back
        self.assertEqual(self.commands.count(['ufw', '--force', 'enable']), 1)

    def test_restore_leaves_ufw_alone_when_tuxgate_did_not_turn_it_off(self):
        self.ufw()
        with mock.patch.object(cli, 'ask', return_value=True):
            cli.cmd_restore(types.SimpleNamespace(yes=True))
        self.assertNotIn(['ufw', '--force', 'enable'], self.commands)

    def test_a_configuration_that_fails_gives_ufw_back(self):
        path = self.ufw(applied=False)
        self.assertEqual(self.enable(), 1)
        self.assertIn(['ufw', 'disable'], self.commands)
        self.assertIn(['ufw', '--force', 'enable'], self.commands)
        self.assertFalse(os.path.exists(path))

    def test_nothing_is_applied_when_ufw_cannot_be_turned_off(self):
        path = self.ufw(disable_fails=True)
        code = self.enable()
        self.assertIn('ufw disable failed', str(code))
        self.assertFalse(os.path.exists(path))  # nothing to give back
        cli.Engine.assert_not_called()

    def test_disable_ufw_does_not_cover_firewalld(self):
        self.ufw(firewalld=True)
        code = self.enable()
        self.assertIn('firewalld', str(code))
        self.assertNotIn('ufw and', str(code))
        self.assertNotIn(['ufw', 'disable'], self.commands)


class IpsecTunnels(Base):
    """IPsec site to site: a VTI link and a strongSwan connection; refused when anything is doubtful."""
    PSK = 'not-a-real-secret-42'

    def setUp(self):
        super().setUp()
        self.u['interfaces'].append({
            'identification': {'id': 'vti64', 'type': 'tunnel'}, 'status': {'enabled': True, 'mtu': 1419},
            'tunnel': {'id': 64, 'mode': 'vti', 'localAddress': {'source': 'static', 'address': '203.0.113.2'},
                       'interface': {'id': 'vti64'}, 'ikey': 1, 'okey': 1, 'remoteAddress': '198.51.100.7'}})
        self.vpn = {'enabled': True, 'type': 'tunnel', 'ikeVersion': 'v2',
                    'ikeCiphers': [{'encryption': 'aes256', 'hash': 'sha256', 'dhGroup': 14}],
                    'espCiphers': [{'encryption': 'aes128', 'hash': 'sha1', 'dhGroup': 14}],
                    'espLifetime': 3600, 'ikeLifetime': 28800, 'dpdAction': 'restart', 'dpdDelay': 30,
                    'dpdTimeout': 120, 'fragmentation': 'yes', 'aggressiveMode': False, 'startupAction': 'start',
                    'remoteSubnets': [], 'localSubnets': [], 'localAddress': {'source': 'interface', 'id': 'vti64'},
                    'preSharedKey': self.PSK, 'localIdentifier': {'type': 'fqdn', 'value': 'home.example.org'}}
        self.u['vpn/ipsec/site-to-site'] = [self.vpn]

    def links(self):
        warnings = []
        return ipsec.wanted(self.u, warnings), warnings

    def test_a_tunnel_becomes_a_vti_link_and_a_connection(self):
        (link,), warnings = self.links()
        self.assertEqual(warnings, [])
        self.assertEqual((link['name'], link['local'], link['remote'], link['key'], link['mtu']),
                         ('vti64', '203.0.113.2', '198.51.100.7', ipsec.KEY_BASE + 64, 1419))
        text = ipsec.render([link])
        for line in ('version = 2', 'local_addrs = 203.0.113.2', 'remote_addrs = 198.51.100.7',
                     'proposals = aes256-sha256-modp2048', 'esp_proposals = aes128-sha1-modp2048',
                     'local_ts = 0.0.0.0/0', 'remote_ts = 0.0.0.0/0', 'mark_in = 0x49500040',
                     'mark_out = 0x49500040', 'id = @home.example.org', 'start_action = start',
                     'dpd_action = restart', 'rekey_time = 28800s', 'secret = "%s"' % self.PSK):
            self.assertIn(line, text)
        self.assertNotIn('dpd_timeout', text)  # IKEv1 only

    def test_plan_links_routes_and_kernel_settings(self):
        self.u['routes/static'].append({'enabled': True, 'type': 'interface', 'destination': '10.99.0.0/24',
                                        'distance': 30, 'interface': 'vti64'})  # the shape the controller sends
        plan = self.plan()
        self.assertEqual([x['name'] for x in plan.ipsec], ['vti64'])
        self.assertIn(['10.99.0.0/24', 'dev', 'vti64', 'metric', '30'], plan.routes)
        self.assertEqual(plan.sysctl['net/ipv4/conf/vti64/disable_policy'], '1')
        self.assertIn('IPsec tunnel (route based, IKEv2)', plan.describe())
        self.assertFalse([w for w in plan.warnings if 'non géré' in w and 'tunnel' in w])

    def test_secrets_and_addresses_are_not_printed(self):
        plan = self.plan()
        text = plan.describe() + '\n'.join(plan.warnings)
        for secret in (self.PSK, '198.51.100.7', '203.0.113.2'):
            self.assertNotIn(secret, text)

    def test_the_route_is_only_followed_when_the_tunnel_exists(self):
        self.u['vpn/ipsec/site-to-site'] = []
        self.u['routes/static'].append({'enabled': True, 'type': 'interface', 'destination': '10.99.0.0/24',
                                        'distance': 30, 'interface': 'vti64'})
        plan = self.plan()  # the interface is declared: the route follows it, no crash on the string form
        self.assertEqual(plan.ipsec, [])
        self.u['routes/static'][-1]['interface'] = 'vti99'
        plan = self.plan()
        self.assertTrue(any('vti99 is not managed' in w for w in plan.warnings))

    def test_doubtful_tunnels_are_ignored_with_a_warning(self):
        cases = {'weak cipher': lambda v: v['ikeCiphers'][0].update(encryption='3des'),
                 'weak hash': lambda v: v['espCiphers'][0].update(hash='md5'),
                 'weak group': lambda v: v['ikeCiphers'][0].update(dhGroup=2),
                 'IKE without group': lambda v: v['ikeCiphers'][0].update(dhGroup=None),
                 'no algorithm': lambda v: v.update(ikeCiphers=[]),
                 'aggressive mode': lambda v: v.update(aggressiveMode=True),
                 'IKE version': lambda v: v.update(ikeVersion='v3'),
                 'no key': lambda v: v.pop('preSharedKey'),
                 'short key': lambda v: v.update(preSharedKey='abc'),
                 'quote in key': lambda v: v.update(preSharedKey='abcdefgh"}\n'),
                 'backslash in key': lambda v: v.update(preSharedKey='abcdefgh\\x'),
                 'newline in key': lambda v: v.update(preSharedKey='abcdefgh\nsecrets {'),
                 'odd lifetime': lambda v: v.update(ikeLifetime='9'),
                 'dead peer action': lambda v: v.update(dpdAction='reboot'),
                 'identifier': lambda v: v.update(localIdentifier={'type': 'fqdn', 'value': 'a b; c'}),
                 'IPv6 network': lambda v: v.update(remoteSubnets=['2001:db8::/32']),
                 'policy based': lambda v: v.update(type='policy'),
                 'other interface': lambda v: v['localAddress'].update(id='vti65')}
        for why, change in cases.items():
            self.setUp()
            change(self.vpn)
            links, warnings = self.links()
            self.assertEqual(links, [], why)
            self.assertEqual(len(warnings), 1, why)
            self.assertTrue(warnings[0].startswith('IPsec vti'), why)
            self.assertNotIn(self.PSK, warnings[0], why)

    def test_bad_tunnel_addresses_are_ignored(self):
        for change in (lambda t: t['localAddress'].update(address='::1'), lambda t: t.update(remoteAddress='vpn.example.org'),
                       lambda t: t.update(remoteAddress='0.0.0.0'), lambda t: t['localAddress'].update(source='interface'),
                       lambda t: t.update(mode='gre')):
            self.setUp()
            change(self.u['interfaces'][-1]['tunnel'])
            self.assertEqual(self.links()[0], [])

    def test_disabled_tunnels_and_interfaces_are_left_out(self):
        self.vpn['enabled'] = False
        self.assertEqual(self.links(), ([], []))
        self.setUp()
        self.u['interfaces'][-1]['status']['enabled'] = False
        self.assertEqual(self.links(), ([], []))

    def test_ikev1_and_subnets(self):
        self.vpn.update(ikeVersion='v1', localSubnets=['192.168.1.0/24'], remoteSubnets=['10.99.0.0/24', '10.98.0.5/32'],
                        remoteIdentifier={'type': 'ip', 'value': '198.51.100.7'})
        (link,), _ = self.links()
        text = ipsec.render([link])
        for line in ('version = 1', 'dpd_timeout = 120s', 'local_ts = 192.168.1.0/24',
                     'remote_ts = 10.99.0.0/24,10.98.0.5/32'):
            self.assertIn(line, text)

    def test_the_link_is_created_changed_and_brought_up(self):
        (link,), _ = self.links()
        calls = []
        now = {}

        def fake_run(cmd, check=True, stdin=None):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0, stdout='[]', stderr='')

        def fake_live():
            return dict(now, **{link['name']: {'mac': None, 'master': None, 'kind': 'vti', 'v4': [], 'v6': [],
                                               'all4': [], 'all6': []}}) if calls else now

        with mock.patch.object(net, 'run', fake_run), mock.patch.object(net, 'live', fake_live):
            net.reconcile([link], [], {}, lambda m: None)
            self.assertIn(['ip', 'link', 'add', 'vti64', 'type', 'vti', 'local', '203.0.113.2', 'remote',
                           '198.51.100.7', 'key', str(ipsec.KEY_BASE + 64)], calls)
            self.assertIn(['ip', 'link', 'set', 'vti64', 'mtu', '1419'], calls)
            self.assertIn(['ip', 'link', 'set', 'vti64', 'up'], calls)
            calls.clear()
            now['vti64'] = {'mac': None, 'master': None, 'kind': 'vti', 'v4': [], 'v6': [], 'all4': [], 'all6': []}
            net.reconcile([link], [], {'created': ['vti64']}, lambda m: None)
            self.assertIn(['ip', 'link', 'set', 'vti64', 'type', 'vti', 'local', '203.0.113.2', 'remote',
                           '198.51.100.7', 'key', str(ipsec.KEY_BASE + 64)], calls)
            self.assertNotIn('add', [c[2] for c in calls if c[:2] == ['ip', 'link']])

    def files(self, active=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, 'tuxgate.conf')
        self.calls = []

        def fake_run(cmd, check=True, stdin=None):
            self.calls.append(cmd)
            return types.SimpleNamespace(returncode=0 if active and cmd[1] == 'is-active' else int(cmd[1] == 'is-active'),
                                         stdout='', stderr='')

        self.settings = os.path.join(tmp.name, 'settings.conf')
        for p in (mock.patch.object(ipsec, 'CONF', path), mock.patch.object(net, 'run', fake_run),
                  mock.patch.object(ipsec, 'SETTINGS', self.settings)):
            p.start()
            self.addCleanup(p.stop)
        return path

    def test_the_file_of_strongswan_is_private_and_the_service_started_once(self):
        path, state = self.files(), {}
        (link,), _ = self.links()
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        self.assertEqual(ipsec.apply([link], state, lambda m: None, engine.write), [])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)  # it holds the key
        self.assertIn(['systemctl', 'start', ipsec.SERVICE], self.calls)
        self.assertIn(['swanctl', '--load-all'], self.calls)
        self.assertTrue(state['ipsec'] and state['ipsec_started'])
        self.assertFalse([c for c in self.calls if self.PSK in ' '.join(c)])  # never on a command line
        self.calls.clear()
        self.assertEqual(ipsec.remove(state, lambda m: None), [])  # no tunnel any more
        self.assertFalse(os.path.exists(path))
        self.assertIn(['systemctl', 'stop', ipsec.SERVICE], self.calls)
        self.assertFalse(state['ipsec'] or state['ipsec_started'])
        self.assertFalse(os.path.exists(self.settings))  # given back with the tunnels

    def test_strongswan_is_kept_from_routing_the_networks_of_the_tunnel(self):
        path, state = self.files(), {}
        (link,), _ = self.links()
        ipsec.apply([link], state, lambda m: None, engine.write)
        with open(self.settings) as f:
            self.assertEqual(f.read().count('install_routes = no'), 2)  # charon-systemd and charon
        self.assertNotIn(['systemctl', 'restart', ipsec.SERVICE], self.calls)  # it was not running yet

    def test_a_service_that_was_running_is_restarted_once_and_never_stopped(self):
        path, state = self.files(active=True), {}
        (link,), _ = self.links()
        ipsec.apply([link], state, lambda m: None, engine.write)
        self.assertNotIn(['systemctl', 'start', ipsec.SERVICE], self.calls)
        self.assertEqual(self.calls.count(['systemctl', 'restart', ipsec.SERVICE]), 1)  # to read the settings
        ipsec.apply([link], state, lambda m: None, engine.write)
        self.assertEqual(self.calls.count(['systemctl', 'restart', ipsec.SERVICE]), 1)  # nothing changed
        ipsec.remove(state, lambda m: None)
        self.assertNotIn(['systemctl', 'stop', ipsec.SERVICE], self.calls)
        self.assertFalse(os.path.exists(path))

    def test_without_swanctl_the_tunnels_stay_closed_and_the_rest_is_applied(self):
        plan = self.plan()
        with mock.patch.object(engine.shutil, 'which', side_effect=lambda x: '/bin/' + x if x == 'wg' else None), \
                mock.patch.object(net, 'run'), mock.patch.object(engine.Plan, '_test_dnsmasq'):
            plan.validate('/tmp')
        self.assertEqual(plan.ipsec, [])
        self.assertFalse([x for x in plan.links if x['kind'] == 'vti'])
        self.assertTrue(any('swanctl' in w for w in plan.warnings))


class OpenVpnTunnels(Base):
    """OpenVPN: a site to site tunnel with a static key, and a client file rebuilt from a whitelist."""
    KEY = '0123456789abcdef' * 32
    PEM = '-----BEGIN CERTIFICATE-----\nTm90IGEgcmVhbCBjZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n'
    BASE = ['client', 'dev tun', 'proto udp', 'remote vpn.example.org 1194', 'nobind', 'cipher AES-256-GCM',
            'auth SHA256', 'remote-cert-tls server', 'auth-user-pass']

    def setUp(self):
        super().setUp()
        self.peer = {'name': 'site', 'id': '1', 'enabled': True, 'mode': 'peer',
                     'authentication': [{'method': 'sharedKey', 'keyData': self.KEY}],
                     'routePull': False, 'redirectGateway': False,
                     'tunnel': {'protocol': 'udp', 'localPeer': {'port': 1194, 'endpointIP': '10.254.99.1'},
                                'remotePeer': {'hostsList': [{'host': '198.51.100.7', 'port': 1194}],
                                               'endpointIP': '10.254.99.2'},
                                'encryptionCiphers': ['AES-256-CBC']},
                     'remoteNetworks': ['10.99.0.0/24']}

    def client(self, lines=None, extra=(), blocks=None, **entry):
        text = '\n'.join(list(lines or self.BASE) + list(extra)) + '\n'
        text += '<ca>\n%s</ca>\n' % self.PEM if blocks is None else blocks
        out = {'id': '1', 'enabled': True, 'authentication': {'username': 'alice', 'password': 'not-a-real-one'},
               'configuration': base64.b64encode(text.encode()).decode()}
        out.update(entry)
        return out

    def links(self):
        warnings = []
        return openvpn.wanted(self.u, warnings), warnings

    def refused(self, why, **kw):
        self.u['vpn/openvpn/raws'] = [self.client(**kw)]
        links, warnings = self.links()
        self.assertEqual(links, [])
        self.assertIn(why, ' '.join(warnings))

    def test_a_site_to_site_tunnel(self):
        self.u['vpn/openvpn/peers'] = [self.peer]
        (link,), warnings = self.links()
        self.assertEqual(warnings, [])
        self.assertEqual((link['name'], link['kind'], link['client']), ('tun1', 'tun', False))
        for line in ('dev tun1', 'proto udp4', 'lport 1194', 'remote 198.51.100.7 1194',
                     'ifconfig 10.254.99.1 10.254.99.2', 'cipher AES-256-CBC', 'auth SHA1', 'script-security 1'):
            self.assertIn(line, link['conf'].splitlines())
        self.assertIn('-----BEGIN OpenVPN Static key V1-----\n' + self.KEY[:32], link['conf'])
        self.assertEqual(openvpn.routes([link]), [['10.99.0.0/24', 'dev', 'tun1', 'metric', '1']])

    def test_a_doubtful_tunnel_stays_closed(self):
        for change in ({'tunnel': dict(self.peer['tunnel'], encryptionCiphers=['BF-CBC'])},
                       {'authentication': [{'method': 'sharedKey', 'keyData': 'abc'}]},
                       {'tunnel': dict(self.peer['tunnel'], protocol='tcp')},
                       {'tunnel': dict(self.peer['tunnel'], remotePeer={
                           'endpointIP': '10.254.99.2', 'hostsList': [{'host': 'a\nup /bin/sh', 'port': 1}]})}):
            self.u['vpn/openvpn/peers'] = [dict(self.peer, **change)]
            links, warnings = self.links()
            self.assertEqual(links, [], change)
            self.assertIn('tunnel ignored', warnings[0])

    def test_server_mode_is_reported_not_started(self):
        self.u['vpn/openvpn/peers'] = [dict(self.peer, id='2', mode='server')]
        links, warnings = self.links()
        self.assertEqual(links, [])
        self.assertIn('server mode is not handled', warnings[0])

    def test_a_client_file_is_rebuilt(self):
        extra = ['redirect-gateway def1', 'dhcp-option DNS 10.0.0.1', 'route 0.0.0.0 0.0.0.0', 'verb 9',
                 'verify-x509-name "CN=vpn.example.org, O=Example" subject', '# comment', '; other']
        self.u['vpn/openvpn/raws'] = [self.client(extra=extra)]
        (link,), warnings = self.links()
        self.assertEqual(warnings, [])
        lines = link['conf'].splitlines()
        self.assertEqual((link['name'], link['client']), ('tunovpnc1', True))
        for line in ('client', 'dev tunovpnc1', 'remote vpn.example.org 1194', 'route-nopull', 'script-security 1',
                     'pull-filter ignore "redirect-gateway"', 'auth-user-pass /etc/openvpn/client/tuxgate-tunovpnc1.auth',
                     'verify-x509-name "CN=vpn.example.org, O=Example" subject', 'verb 3', '<ca>'):
            self.assertIn(line, lines)
        for gone in ('dev tun', 'redirect-gateway def1', 'dhcp-option DNS 10.0.0.1', 'route 0.0.0.0 0.0.0.0',
                     'verb 9'):
            self.assertNotIn(gone, lines)
        self.assertEqual(link['auth'], 'alice\nnot-a-real-one\n')
        self.assertEqual(openvpn.routes([link]), [])

    def test_anything_able_to_run_a_command_or_reach_a_file_is_refused(self):
        for line in ('up "/bin/touch /tmp/x"', 'down /bin/sh', '--up /bin/sh', '"up" /bin/sh', 'script-security 2',
                     'plugin /tmp/evil.so', 'tls-verify /bin/sh', 'route-up /bin/sh', 'ipchange /bin/sh',
                     'learn-address /bin/sh', 'client-connect /bin/sh', 'config /etc/shadow', 'log /etc/passwd',
                     'status /etc/passwd', 'writepid /etc/passwd', 'management 0.0.0.0 1234', 'iproute /bin/sh',
                     'askpass /etc/shadow', 'secret /etc/shadow', 'ca /etc/shadow', 'cd /', 'chroot /', 'daemon',
                     'providers legacy', 'engine x', 'dev tap', 'cipher BF-CBC', 'auth MD5', 'tls-cipher DEFAULT:@SECLEVEL=0',
                     'verify-x509-name "a\\"b"', 'remote $(id) 1194', 'dev tun "x'):
            self.u['vpn/openvpn/raws'] = [self.client(extra=[line])]
            links, warnings = self.links()
            self.assertEqual(links, [], line)
            self.assertIn('tunnel ignored', warnings[0], line)

    def test_inline_blocks_only_hold_certificates(self):
        ca = '<ca>\n%s</ca>\n' % self.PEM
        for blocks in ('<ca>\nup /bin/sh\n</ca>\n', ca + '<connection>\nremote a 1\nup /bin/sh\n</connection>\n',
                       '<ca>\n' + self.PEM, '<ca>\n-----BEGIN CERTIFICATE-----\nup /bin/sh\n'
                       '-----END CERTIFICATE-----\n</ca>\n', ''):
            self.u['vpn/openvpn/raws'] = [self.client(blocks=blocks)]
            self.assertEqual(self.links()[0], [], blocks)
        text = '<ca>\nCertificate: text before\n%sup /bin/sh\n</ca>\n' % self.PEM  # outside the markers: dropped
        self.u['vpn/openvpn/raws'] = [self.client(blocks=text)]
        self.assertNotIn('up /bin/sh', self.links()[0][0]['conf'])

    def test_credentials_and_file_are_checked(self):
        self.refused('user name or password', authentication={'username': 'a\nb', 'password': 'x'})
        self.refused('cannot be read', configuration='%%%')
        self.refused('no remote server', lines=['client', 'dev tun'])

    def test_plan_interfaces_policy_routes_and_missing_program(self):
        self.u['vpn/openvpn/raws'] = [self.client()]
        self.u['routes/tables'] = [{'id': 101, 'interface': 'tunovpnc1'}]
        self.u['firewall/pbr'] = {'rules': [{'enabled': True, 'description': 'p', 'id': 1, 'ipVersion': 'v4only',
                                             'routingMode': {'mode': 'table', 'pbrTable': 101}}]}
        plan = self.plan()
        self.assertEqual(plan.policy['tables'][101]['dev'], 'tunovpnc1')
        described = plan.describe()
        self.assertIn('OpenVPN client', described)
        self.assertNotIn('not-a-real-one', described)
        with mock.patch.object(engine.shutil, 'which', return_value=None), self.assertRaises(net.NetError):
            plan.validate('/nonexistent')

    def test_the_gateway_announces_openvpn(self):
        payload = {'udapi_version': {'versionDetail': {}}}
        openvpn.declare(payload)
        self.assertEqual(payload['udapi_caps'], 128)
        self.assertEqual(payload['udapi_version']['versionDetail'], {'vpn/openvpn/peers': 8, 'vpn/openvpn/raws': 8})

    def test_apply_writes_private_files_starts_units_and_removes_them(self):
        self.u['vpn/openvpn/peers'] = [self.peer]
        self.u['vpn/openvpn/raws'] = [self.client()]
        links = self.links()[0]
        written, calls, state = {}, [], {}

        def run(cmd, **kw):
            calls.append(' '.join(cmd))
            return types.SimpleNamespace(returncode=1 if 'is-active' in cmd else 0, stdout='', stderr='')

        with mock.patch.object(net, 'run', side_effect=run), mock.patch.object(openvpn.os, 'unlink'):
            self.assertEqual(openvpn.apply(links, state, lambda m: None, written.__setitem__), [])
            self.assertIn('systemctl restart --no-block openvpn-server@tuxgate-tun1.service', calls)
            self.assertIn('systemctl restart --no-block openvpn-client@tuxgate-tunovpnc1.service', calls)
            self.assertEqual(sorted(written), ['/etc/openvpn/client/tuxgate-tunovpnc1.auth',
                                               '/etc/openvpn/client/tuxgate-tunovpnc1.conf',
                                               '/etc/openvpn/server/tuxgate-tun1.conf'])
            openvpn.remove(state, lambda m: None)
        self.assertIn('systemctl stop openvpn-server@tuxgate-tun1.service', calls)
        self.assertEqual(state['openvpn'], {})


class Imports(unittest.TestCase):
    def test_each_module_can_be_imported_first(self):
        root = os.path.dirname(os.path.dirname(__file__))
        names = sorted(f[:-3] for f in os.listdir(os.path.join(root, 'tuxgate')) if f.endswith('.py') and f[0] != '_')
        for name in names:
            if name in ('inform', 'vendor'):  # needs the emulator on the path
                continue
            res = subprocess.run([sys.executable, '-B', '-c', 'import tuxgate.' + name], cwd=root, capture_output=True,
                                 text=True)
            self.assertEqual(res.returncode, 0, '%s: %s' % (name, res.stderr[-300:]))


if __name__ == '__main__':
    unittest.main()
