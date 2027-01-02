"""Construction du plan, application avec contrôle, et retour arrière."""
import configparser
import hashlib
import json
import os
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse

from . import dns, dnsfilter, firewall, geoip, gwsettings, ids, ipsec, lan, net, openvpn, pbr, pd, qos, vpn, wan, wanif

KNOWN = {'interfaces', 'services', 'system', 'unifi', 'version', 'versionFormat', 'versionDetail', 'firewall/nat',
         'firewall/sets', 'firewall/filter', 'firewall/settings', 'routes/static', 'services/radius-profiles',
         'firewall/pbr', 'routes/tables', 'qos', 'qos/ip', 'sla/monitors', 'sla/policies'} \
    | vpn.HANDLED
# Services sans équivalent ici : signalés seulement s'ils sont activés dans UniFi
UNMANAGED = {'arpInspection': 'inspection ARP'}
ERRORS = (net.NetError, firewall.Refused, firewall.Unsupported, KeyError, TypeError, ValueError, AttributeError,
          subprocess.SubprocessError, OSError)


def write(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))  # mode 0600 : la configuration contient des secrets
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class Plan:
    def __init__(self, raw, cfg):
        self.raw, self.warnings = raw, []
        self.digest = hashlib.sha256(raw.encode()).hexdigest()
        udapi = json.loads(raw)['udapi']
        self.ifmap, self.links = net.wanted(udapi, cfg, self.warnings)
        self.ipsec = [x for x in self.links if x['kind'] == 'vti']
        self.routes = net.wanted_routes(udapi, cfg, self.ifmap, self.warnings) + vpn.routes(self.links) \
            + openvpn.routes(self.links)
        self.warnings += vpn.unmanaged(udapi)
        self.wanif = wanif.wanted(udapi, cfg, self.ifmap, self.warnings)
        self.pd = pd.wanted(udapi, cfg, self.ifmap, self.warnings)
        self.ids =ids.wanted(udapi, self.ifmap, self.links, self.warnings)
        self.lan = lan.wanted(udapi, self.ifmap, self.links, cfg.ports.values(), cfg.path_in_state(''), self.warnings)
        self.qos = qos.wanted(udapi, self.ifmap, self.warnings)
        live = net.live()
        if getattr(cfg, 'mode', 'apply') != 'apply':  # in apply mode, applying reports it once the lease had time
            self.warnings += wanif.no_address(self.wanif, live)
        for link in self.links:  # adresses futures des réseaux locaux
            entry = live.setdefault(link['name'], {'v6': []})
            entry.update(v4=link['addrs'], all4=link['addrs'])
            for key in ('v6', 'all6') if link.get('addrs6') else ():  # added to the ones already present
                entry[key] = sorted(set(entry.get(key, [])) | set(link['addrs6']))
        self.policy = pbr.wanted(udapi, cfg, self.links, self.warnings)
        self.dnsfilter = dnsfilter.wanted(udapi, self.ifmap, self.links, self.warnings,
                                          cfg.path_in_state('categories'))
        self.wan_devs = []
        for uid in sorted(wan.uids(udapi, cfg)):
            try:
                self.wan_devs.append(self.ifmap(uid))
            except KeyError:
                pass
        fw = firewall.Firewall(udapi, cfg, self.ifmap, live, self.warnings, self.policy, self.lan['upnp'],
                               [x['name'] for x in self.links if x.get('clamp')], self.dnsfilter,
                               self.wan_devs)
        self.nft = fw.render()
        self.dynamic = fw.dynamic
        leases = cfg.path_in_state('dnsmasq.leases')
        self.dnsmasq = dns.render(udapi, self.ifmap, leases, self.warnings)
        # fallback: if dnsmasq rejects the IPv6 advertisements (syntax not verified everywhere), the rest still applies
        self.dnsmasq_no_ra = dns.render(udapi, self.ifmap, leases, [], ipv6=False)
        self.wans = wan.wanted(udapi, self.ifmap, self.warnings)
        for k in sorted(set(udapi) - KNOWN):
            if udapi[k]:
                self.warnings.append('section « %s » non gérée' % k)
        svc = udapi.get('services') or {}
        for k, label in UNMANAGED.items():
            if (svc.get(k) or {}).get('enabled'):
                self.warnings.append('%s activé dans UniFi mais non géré' % label)
        if any(c['config']['name'] == 'AUTHORIZED_GUESTS' for c in udapi['firewall/filter']) \
                and cfg.guest_authorized == 'none':
            self.warnings.append('portail invité non géré : les invités n\'ont pas accès à Internet '
                                 '([guest] authorized = all pour les autoriser tous)')
        # a VLAN WAN is created like any VLAN; wanif configures it. Added last: nothing else treats it as a network
        self.links = self.links + [{'name': w['dev'], 'kind': 'vlan', 'parent': w['vlan']['parent'],
                                    'vid': w['vlan']['vid'], 'addrs': [], 'addrs6': [], 'wan': True}
                                   for w in self.wanif if w.get('vlan')]
        self.kernel = gwsettings.sysctl(udapi, sorted({x['name'] for x in self.links} | set(self.wan_devs)),
                                        self.warnings)
        self.ntp = gwsettings.ntp(udapi, self.warnings)
        self.warnings = list(dict.fromkeys(self.warnings))

    def validate(self, state_dir):
        if any(x['kind'] == 'wireguard' for x in self.links) and not shutil.which('wg'):
            raise net.NetError('"wg" not found: install wireguard-tools')
        if self.ipsec and not shutil.which('swanctl'):  # the tunnels stay closed, the rest is applied
            self.warnings.append('IPsec: "swanctl" not found (install strongswan-swanctl), tunnels ignored')
            self.links = [x for x in self.links if x['kind'] != 'vti']
            self.ipsec = []
        if any(x['kind'] == 'tun' for x in self.links) and not shutil.which('openvpn'):
            self.warnings.append('OpenVPN: "openvpn" not found (install openvpn), tunnels ignored')
            self.links = [x for x in self.links if x['kind'] != 'tun']
            self.routes = [r for r in self.routes if not (len(r) > 2 and r[2].startswith('tun'))]
            if self.policy['tables']:
                raise net.NetError('policy routes need OpenVPN: install openvpn')
        net.run(['nft', '-c', '-f', '-'], stdin=self.nft)
        try:
            self._test_dnsmasq(state_dir, self.dnsmasq)
        except net.NetError as e:
            if 'enable-ra' not in (self.dnsmasq or ''):
                raise
            self._test_dnsmasq(state_dir, self.dnsmasq_no_ra)  # rejected too: the error is not about IPv6
            self.warnings.append('IPv6: dnsmasq rejects the router advertisements, they are disabled (%s)'
                                 % ' '.join(str(e).split())[-120:])
            self.dnsmasq = self.dnsmasq_no_ra
        for f in self.dnsfilter:
            self._test_dnsmasq(state_dir, f['conf'])

    @staticmethod
    def _test_dnsmasq(state_dir, conf):
        if conf:
            path = os.path.join(state_dir, 'dnsmasq.check')
            write(path, conf)
            try:
                net.run(['dnsmasq', '--test', '--conf-file=' + path])
            finally:
                os.unlink(path)

    @property
    def sysctl(self):
        """Kernel settings. ARP: a card only answers for its own addresses, as a router does; by default Linux also
        answers for the other cards', and two of them on one segment then take each other's address away.
        IPv6 forwarding as soon as a local network needs it (address or advertisements).
        accept_ra=2 on the WAN: without it, enabling forwarding would make the kernel ignore the router
        advertisements the WAN receives."""
        out = {'net/ipv4/conf/all/arp_ignore': '1', 'net/ipv4/conf/all/arp_announce': '2'}
        out.update(self.kernel)  # ARP cache and connection tracking timeouts chosen in UniFi
        for x in self.ipsec:  # the IPsec policies are matched by the mark, not by the interface
            out['net/ipv4/conf/%s/disable_policy' % x['name']] = '1'
        if not (any(x.get('addrs6') for x in self.links) or 'enable-ra' in (self.dnsmasq or '')):
            return out
        out['net/ipv6/conf/all/forwarding'] = '1'
        for dev in self.wan_devs:
            out['net/ipv6/conf/%s/accept_ra' % dev] = '2'
        return out

    def describe(self):
        out = ['Interfaces :']
        for x in self.links:
            if x['kind'] == 'vlan':
                what = 'VLAN %d sur %s' % (x['vid'], x['parent'])
            elif x['kind'] == 'switch':
                what = 'switch: ' + ('; '.join(
                    '%s (%s)' % (m, ', '.join('%d%s' % (v, ' untagged' if native else '')
                                              for v, native in sorted(x['vlans'][m].items())))
                    for m in x['members']) or 'no port')
            elif x['kind'] == 'wireguard':  # never the key: only the role, the port and the number of peers
                what = 'WireGuard %s, %d peer(s)' % (('client' if x['client'] else 'server port %d' % x['port']),
                                                     x['peers'])
            elif x['kind'] == 'tun':  # never the key, the file or the addresses
                what = 'OpenVPN %s' % ('client' if x['client'] else 'site to site')
            elif x['kind'] == 'vti':  # never the key nor the addresses: only the IKE version
                what = 'IPsec tunnel (route based, IKEv%d)' % x['version']
            else:
                what = 'pont de %s' % (', '.join(x['members']) or '(aucun port)')
            out.append('  %-12s %s %s' % (x['name'], what, ' '.join(x['addrs'] + x.get('addrs6', []))))
        if self.wanif:
            out.append('WAN interfaces (systemd-networkd):')
            out += ['  %-12s %s, route metric %d' % (
                w['dev'], 'DHCP' if w['mode'] == 'dhcp' else '%s via %s' % (' '.join(w['addrs']), w['gateway'] or '-'),
                w['metric']) for w in self.wanif]
        out.append('Routes :')
        out += ['  ' + ' '.join(r) for r in self.routes] or ['  (aucune)']
        if self.policy['tables']:
            out.append('Policy routing:')
            out += ['  table %d -> %s%s' % (t, v['dev'], ' (strict: blocked if the VPN goes down)' if v['strict'] else '')
                    for t, v in sorted(self.policy['tables'].items())]
        if self.ids:
            out.append('IDS (alerts only): ' + ', '.join(a[7:] for a in self.ids.split() if a.startswith('--pcap=')))
        on = [label for key, label in (('upnp', 'UPnP'), ('igmp', 'IGMP proxy'), ('mdns', 'mDNS relay')) if self.lan[key]]
        if on:
            out.append('Services: ' + ', '.join(on))
        if self.dnsfilter:
            out.append('DNS filtering (blocked domains) on: ' + ', '.join(
                sorted({d for f in self.dnsfilter for d in f['devs']})))
        if self.qos:
            out.append('Smart Queues: ' + ', '.join('%s (down %s, up %s kbit/s)' % (d, r[0] or '-', r[1] or '-')
                                                   for d, r in sorted(self.qos.items())))
        if self.wans:
            out.append('WAN failover, by priority: ' + ', '.join(w['dev'] for w in self.wans))
        out.append('Pare-feu : %d règles nftables' % self.nft.count(' counter '))
        out.append('DHCP : %d plages, %d baux fixes' % ((self.dnsmasq or '').count('\ndhcp-range='),
                                                        (self.dnsmasq or '').count('\ndhcp-host=')))
        if self.warnings:
            out.append('Avertissements :')
            out += ['  ! ' + w for w in self.warnings]
        return '\n'.join(out)


class Engine:
    def __init__(self, cfg, log):
        self.cfg, self.log = cfg, log
        self.pending = False  # dernière configuration valide à rétablir
        self._last_refresh = None
        self.monitor = wan.Monitor(log)
        os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
        self.f = cfg.path_in_state

    def received(self):
        """Dernier system_cfg envoyé par le contrôleur (enregistré par l'émulateur), ou None."""
        cp = configparser.RawConfigParser()
        try:
            cp.read(self.cfg.emulator_conf)
            return cp.get('provisioned', 'system_cfg', fallback=None)
        except configparser.Error as e:
            self.log('lecture de %s impossible : %s' % (self.cfg.emulator_conf, e))
            return None

    def _controller(self):
        cp = configparser.RawConfigParser()
        cp.read(self.cfg.emulator_conf)
        u = urllib.parse.urlsplit(cp.get('gateway', 'url', fallback=''))
        return (u.hostname, u.port or 80) if u.hostname else None

    def reachable(self):
        target = self._controller()
        if not target:
            return False
        try:
            socket.create_connection(target, timeout=3).close()
            return True
        except OSError:
            return False

    def status(self, **kw):
        s = read_json(self.f('status.json'), {})
        s.update(kw, at=time.strftime('%Y-%m-%d %H:%M:%S'))
        write(self.f('status.json'), json.dumps(s, indent=1, ensure_ascii=False))

    def _commit(self, plan):
        state = read_json(self.f('state.json'), {})
        # Pare-feu d'abord : aucun nouveau réseau n'existe avant ses règles
        net.run(['nft', '-f', '-'], stdin=plan.nft)
        try:
            openvpn.prune(plan.links, state, self.log)  # before their interfaces are deleted
            failed = net.reconcile(plan.links, plan.routes, state, self.log, plan.policy, plan.sysctl)
            failed += wanif.apply(plan.wanif, state, self.log)  # before pd: it looks for the WAN's networkd file
            failed += ipsec.apply(plan.ipsec, state, self.log, write)  # after the VTI links exist
            failed += openvpn.apply(plan.links, state, self.log, write)  # after the tun interfaces exist
            failed += pd.apply(plan.pd, state, self.log)
            failed += ids.apply(plan.ids, self.f('suricata.env'), self.log, write)
            failed += lan.apply(plan.lan, self.cfg.state_dir, self.log, write)
            failed += qos.apply(plan.qos, state, self.log)
            failed += gwsettings.apply_ntp(plan.ntp, state, self.log)
            write(self.f('qos.json'), json.dumps(plan.qos))
        finally:
            write(self.f('state.json'), json.dumps(state))
        write(self.f('dnsmasq.conf'), plan.dnsmasq or 'port=0\n')
        net.run(shlex.split(self.cfg.dnsmasq_reload))
        failed += dnsfilter.apply(plan.dnsfilter, self.cfg.state_dir, self.log, write)
        write(self.f('dynamic.json'), json.dumps(plan.dynamic))
        write(self.f('wans.json'), json.dumps(plan.wans))
        self._last_refresh = None
        self.refresh()
        return failed

    def apply(self, raw, rollback=True):
        """Applique ; en cas d'échec ou de perte du contrôleur, revient à la dernière configuration valide."""
        digest = hashlib.sha256(raw.encode()).hexdigest()
        try:
            plan = Plan(raw, self.cfg)
            plan.validate(self.cfg.state_dir)
        except ERRORS as e:
            self.log('configuration REFUSÉE, rien n\'a été modifié : %r' % e if isinstance(e, KeyError)
                     else 'configuration REFUSÉE, rien n\'a été modifié : %s' % e)
            retry = time.time() + 600 if isinstance(e, geoip.Unavailable) else None  # a download may work later
            self.status(result='refusée', error=str(e), rejected=digest, retry_after=retry)
            return False
        for w in plan.warnings:
            self.log('avertissement : ' + w)
        before = self.reachable()
        error = None
        try:
            plan.warnings += self._commit(plan)
            if before:
                end = time.monotonic() + self.cfg.check_seconds
                while not self.reachable():
                    if time.monotonic() > end:
                        error = 'contrôleur injoignable après application'
                        break
                    time.sleep(1)
        except ERRORS as e:
            error = str(e)
        if error is None:
            self.pending = False
            write(self.f('last-good.json'), raw)
            write(self.f('last-good.nft'), plan.nft)
            self.status(result='appliquée', error=None, applied=digest, rejected=None, retry_after=None,
                        warnings=plan.warnings)
            self.log('configuration appliquée')
            return True
        self.log('ÉCHEC : %s' % error)
        if rollback:
            self.rollback()
        self.status(result='annulée', error=error, rejected=digest, retry_after=None)
        return False

    def rollback(self):
        if not os.path.exists(self.f('last-good.json')):
            self.log('pas de configuration précédente : remise à l\'état d\'origine')
            self.teardown()
            return
        self.log('retour à la dernière configuration valide')
        self.restore_good()

    def restore_good(self):
        """Réapplique la dernière configuration valide ; réessayé à chaque passage tant que ça échoue
        (carte réseau pas encore prête au démarrage, par exemple). Ne l'efface jamais."""
        try:
            with open(self.f('last-good.json')) as f:
                self._commit(Plan(f.read(), self.cfg))
            self.pending = False
        except ERRORS as e:
            self.pending = True
            self.log('dernière configuration valide pas encore rétablie : %s' % e)
        return not self.pending

    def teardown(self):
        state = read_json(self.f('state.json'), {})
        write(self.f('dnsmasq.conf'), 'port=0\n')
        net.run(shlex.split(self.cfg.dnsmasq_reload), check=False)
        openvpn.remove(state, self.log)
        net.teardown(state, self.log)  # also removes the failover routes
        pd.remove(state, self.log)
        wanif.remove(state, self.log)
        ipsec.remove(state, self.log)
        gwsettings.remove_ntp(state, self.log)
        qos.apply({}, state, self.log)
        ids.apply(None, self.f('suricata.env'), self.log, write)
        lan.apply(None, self.cfg.state_dir, self.log, write)
        dnsfilter.apply([], self.cfg.state_dir, self.log, write)
        self.monitor = wan.Monitor(self.log)
        net.run(['nft', 'delete', 'table', 'inet', firewall.TABLE], check=False)
        write(self.f('state.json'), json.dumps(state))
        for n in ('dynamic.json', 'wans.json', 'qos.json', 'last-good.json', 'last-good.nft'):
            try:
                os.unlink(self.f(n))
            except FileNotFoundError:
                pass
        self.status(result='retirée', error=None, applied=None)

    def refresh(self):
        """Suit les changements d'adresse (WAN en DHCP)."""
        dynamic = read_json(self.f('dynamic.json'), {})
        if not dynamic:
            return
        script = firewall.refresh_script(dynamic, net.live())
        if script != self._last_refresh:
            net.run(['nft', '-f', '-'], stdin=script)
            self._last_refresh = script

    def reshape(self):
        """Put the queues back on a WAN that was recreated (reconnection)."""
        wanted = read_json(self.f('qos.json'), {})
        if not wanted:
            return
        state = read_json(self.f('state.json'), {})
        before = json.dumps(state.get('qos'))
        for failure in qos.apply(wanted, state, self.log):
            self.log(failure)
        if json.dumps(state.get('qos')) != before:
            write(self.f('state.json'), json.dumps(state))

    def tick(self, first=False):
        """Un passage du service : applique ou simule si le contrôleur a envoyé du nouveau."""
        raw = self.received()
        st = read_json(self.f('status.json'), {})
        if raw:
            digest = hashlib.sha256(raw.encode()).hexdigest()
            if self.cfg.mode == 'dry-run':
                if digest != getattr(self, '_seen', None):
                    self._seen = digest
                    try:
                        plan = Plan(raw, self.cfg)
                        plan.validate(self.cfg.state_dir)
                        self.log('SIMULATION, rien n\'est appliqué :\n' + plan.describe())
                        self.status(result='simulée', error=None)
                    except ERRORS as e:
                        self.log('SIMULATION : configuration refusée : %s' % e)
                        self.status(result='simulée (refusée)', error=str(e))
                return
        if self.cfg.mode != 'apply':
            return
        stuck = False
        if first or self.pending:  # at boot: first what worked, then what is new
            stuck = os.path.exists(self.f('last-good.json')) and not self.restore_good()
        retry = st.get('retry_after') and time.time() >= st['retry_after']
        new = raw and digest != st.get('applied') and (digest != st.get('rejected') or retry)
        # a last good configuration that cannot be restored (ports changed by "setup") must not block a newer one
        if stuck and not new:
            return
        if new:
            self.apply(raw)
        else:
            self.refresh()
        self.monitor.run(read_json(self.f('wans.json'), []))
        self.reshape()
