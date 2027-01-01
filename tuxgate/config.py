"""Configuration locale (/etc/tuxgate/gw.conf)."""
import configparser
import ipaddress
import os
import re

CONF = os.environ.get('TUXGATE_CONF', '/etc/tuxgate/gw.conf')
IFNAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}')
RFC1918 = '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16'


class ConfigError(Exception):
    pass


class Config:
    def __init__(self, path=None):
        self.path = path or CONF
        cp = configparser.ConfigParser(interpolation=None)
        if not cp.read(self.path):
            raise ConfigError('%s introuvable : lancez « tuxgate setup »' % self.path)
        self.ports = dict(cp['ports']) if cp.has_section('ports') else {}
        for name in self.ports.values():
            if not IFNAME.fullmatch(name):
                raise ConfigError('nom d\'interface invalide : %r' % name)
        self.wan = cp.get('general', 'wan', fallback='eth1')
        if not self.ports or self.wan not in self.ports:
            raise ConfigError('[ports] doit décrire au moins un LAN et le WAN (%s)' % self.wan)
        if len(set(self.ports.values())) != len(self.ports):
            raise ConfigError('une même interface physique est affectée à deux ports')
        self.wan2 = cp.get('general', 'wan2', fallback='')  # optional second WAN, as named in [ports]
        if self.wan2 and (self.wan2 not in self.ports or self.wan2 == self.wan):
            raise ConfigError('[general] wan2 must name a port of [ports] other than wan (%s)' % self.wan)
        # the port the emulated LAN stands for: the first one that is not a WAN
        self.lan = next((k for k in self.ports if k not in (self.wan, self.wan2)), None)
        self.mode = cp.get('general', 'mode', fallback='dry-run')
        if self.mode not in ('dry-run', 'apply'):
            raise ConfigError('mode doit valoir dry-run ou apply')
        self.state_dir = cp.get('general', 'state_dir', fallback='/var/lib/tuxgate')
        self.emulator_conf = cp.get('general', 'emulator_conf',
                                    fallback=os.path.join(self.state_dir, 'emulator.conf'))
        self.geoip_database = cp.get('geoip', 'database', fallback=os.path.join(self.state_dir, 'geoip.csv'))
        self.geoip_download = not cp.has_option('geoip', 'database')
        self.isp_lookup = cp.getboolean('isp', 'lookup', fallback=True)
        self.dnsmasq_reload = cp.get('general', 'dnsmasq_reload',
                                     fallback='systemctl restart tuxgate-dnsmasq.service')
        self.check_seconds = cp.getint('safety', 'check_seconds', fallback=20)
        self.always_allow = self._nets(cp.get('safety', 'always_allow', fallback=''))
        self.guest_authorized = cp.get('guest', 'authorized', fallback='none')
        if self.guest_authorized not in ('none', 'all'):
            raise ConfigError('[guest] authorized doit valoir none ou all')
        self.guest_restricted = self._nets(cp.get('guest', 'restricted', fallback=RFC1918))

    @staticmethod
    def _nets(text):
        try:
            return [ipaddress.ip_network(x.strip(), strict=False) for x in text.split(',') if x.strip()]
        except ValueError as e:
            raise ConfigError('adresse invalide : %s' % e)

    def path_in_state(self, name):
        return os.path.join(self.state_dir, name)
