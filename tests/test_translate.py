"""Traduction d'une configuration réelle (UniFi Network 10.6.111), sans toucher au réseau."""
import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from ipaddress import ip_network
from unittest import mock

from tuxgate import engine, firewall, net

FIXTURE = os.path.join(os.path.dirname(__file__), 'fixtures', 'network-10.6.111.json')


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


if __name__ == '__main__':
    unittest.main()
