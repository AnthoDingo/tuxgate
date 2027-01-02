"""Commande tuxgate."""
import argparse
import configparser
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import urllib.request

from . import __version__, categories, coexist, geoip, net, safesearch
from .config import CONF, Config, ConfigError
from .engine import ERRORS, Engine, Plan, read_json, write

SERVICES = ['tuxgate-dnsmasq.service', 'tuxgate-apply.service', 'tuxgate-inform.service',
            'tuxgate-firewall.service']
UOS_API = ('https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-os-server'
           '&filter=eq~~channel~~release&filter=eq~~platform~~linux-%s')
UOS_HOSTS = ('https://fw-download.ubnt.com/', 'https://fw-update.ui.com/', 'https://fw-update.ubnt.com/')


def log(msg):
    print(msg, flush=True)


def systemctl(*args, check=True):
    return subprocess.run(['systemctl', *args], check=check)


def fetch(url):
    return urllib.request.urlopen(
        urllib.request.Request(url, headers={'User-Agent': 'tuxgate/' + __version__}), timeout=60)


def ask(question, assume):
    if assume:
        return True
    try:
        return input(question + ' [o/N] ').strip().lower() in ('o', 'oui', 'y', 'yes')
    except EOFError:
        return False


def emulator_edit(cfg, fn):
    """Modifie la configuration de l'émulateur, service arrêté (il réécrit ce fichier lui-même)."""
    systemctl('stop', 'tuxgate-inform.service', check=False)
    cp = configparser.RawConfigParser()
    cp.read(cfg.emulator_conf)
    fn(cp)
    with open(cfg.emulator_conf + '.new', 'w', opener=lambda p, f: os.open(p, f, 0o600)) as f:
        cp.write(f)
    os.replace(cfg.emulator_conf + '.new', cfg.emulator_conf)


def set_lan_realif(cfg, bridge):
    """Les statistiques du LAN se lisent sur le pont une fois celui-ci créé."""
    lan = cfg.lan

    def fn(cp):
        ports = json.loads(cp.get('gateway', 'ports'))
        for p in ports:
            if p['ifname'] == lan:
                p['realif'] = bridge or cfg.ports[lan]
        cp.set('gateway', 'ports', json.dumps(ports))
    emulator_edit(cfg, fn)


def set_mode(mode):
    with open(CONF) as f:
        lines = f.read().splitlines()
    lines = ['mode = ' + mode if x.replace(' ', '').startswith('mode=') else x for x in lines]
    with open(CONF, 'w') as f:
        f.write('\n'.join(lines) + '\n')


FIBER_FIRMWARE = '6.0.19.36570'  # the UXG-Fiber release in the firmware catalogue of UniFi Network 11.1.65


def layout(lan, wan, wan2=''):
    """What "setup" writes for the emulated gateway: its model, and how its ports map to Linux interfaces.

    Without a second WAN it is the emulator's Gateway Lite (eth0 = LAN, eth1 = WAN). With one it presents a Gateway
    Fiber (UXG-Fiber), whose ports are named as in its UniFi configuration: WAN1 is eth4 and WAN2 is eth5 (the
    controller configures eth5 as the second WAN; eth6 is the SFP+ LAN port). A Cloud Gateway cannot be used here:
    the controller never offers to adopt one.
    -> {'wan': name of the WAN in [ports], 'wan2', 'ports': {emulated name: Linux interface} for gw.conf,
        'emulated': port list of the emulator, 'device', 'display'}"""
    if not wan2:
        return {'wan': 'eth1', 'wan2': '', 'device': 'UXG', 'display': 'Gateway Lite',
                'ports': {'eth0': lan, 'eth1': wan},
                'emulated': [{'ifname': 'eth0', 'name': 'LAN', 'type': 'lan', 'realif': lan},
                             {'ifname': 'eth1', 'name': 'WAN', 'type': 'wan', 'realif': wan}]}
    return {'wan': 'eth4', 'wan2': 'eth5', 'device': 'UXGA6AA', 'display': 'Gateway Fiber',
            'ports': {'eth0': lan, 'eth4': wan, 'eth5': wan2},
            # the first WAN listed is the one the emulator reports routes and gateways for
            'emulated': [{'ifname': 'eth0', 'name': 'LAN', 'type': 'lan', 'realif': lan},
                         {'ifname': 'eth4', 'name': 'WAN', 'type': 'wan', 'realif': wan},
                         {'ifname': 'eth5', 'name': 'WAN2', 'type': 'wan', 'realif': wan2}]}


def packaged_model():
    """The gateway model chosen when the package was installed: 'lite' or 'fiber'."""
    try:
        with open(os.path.join(os.path.dirname(CONF), 'model')) as f:
            return f.read().strip()
    except FileNotFoundError:
        return 'lite'


def packaged_interfaces(live):
    """{'lan', 'wan', 'wan2': interface} chosen in the menus of the package, without those that are gone."""
    try:
        with open(os.path.join(os.path.dirname(CONF), 'interfaces')) as f:
            chosen = dict(line.strip().split('=', 1) for line in f if '=' in line)
    except FileNotFoundError:
        return {}
    return {role: name for role, name in chosen.items() if name in live}


def cmd_setup(a):
    live = {k: v for k, v in net.live().items() if k != 'lo'}
    fiber = packaged_model() == 'fiber'
    chosen = packaged_interfaces(live)
    # an interface given on the command line wins over the menu, whatever role the menu gave it
    given = {a.wan, a.lan, a.wan2}
    chosen = {role: name for role, name in chosen.items() if name not in given}
    wan, lan = a.wan or chosen.get('wan'), a.lan or chosen.get('lan')
    wan2 = a.wan2 or (chosen.get('wan2', '') if fiber else '')
    if chosen:
        log('Chosen at installation: %s ("dpkg-reconfigure tuxgate" changes it)'
            % ', '.join('%s %s' % (role.upper(), chosen[role]) for role in ('lan', 'wan', 'wan2') if role in chosen))
    if not wan or not lan or (fiber and not wan2):
        log('Interfaces :')
        for k, v in live.items():
            log('  %-15s %s %s' % (k, v['mac'], ' '.join(v['v4'])))
    try:
        wan = wan or input('Interface WAN (Internet) : ').strip()
        lan = lan or input('Interface LAN (réseau local) : ').strip()
        url = a.controller or input('Adresse du contrôleur UniFi (IP, ou 127.0.0.1 si sur cette machine) : ').strip()
    except EOFError:
        sys.exit('Précisez --wan, --lan et --controller')
    if fiber and not wan2:
        try:
            wan2 = input('Second WAN interface (Gateway Fiber): ').strip()
        except EOFError:
            pass
        if not wan2:
            sys.exit('The Gateway Fiber needs --wan2; "dpkg-reconfigure tuxgate" selects the Gateway Lite')
    if wan not in live or lan not in live or wan == lan or (wan2 and (wan2 not in live or wan2 in (wan, lan))):
        sys.exit('Interfaces invalides : %s / %s%s' % (wan, lan, ' / ' + wan2 if wan2 else ''))
    lay = layout(lan, wan, wan2)
    if '://' not in url:
        url = 'http://%s:8080/inform' % url
    if os.path.exists(CONF) and not ask('%s existe : le remplacer ? L\'adoption sera à refaire.' % CONF, a.yes):
        sys.exit(1)
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF, 'w') as f:
        f.write('''[general]
# dry-run : affiche ce qui serait fait ; apply : applique réellement (« tuxgate enable »)
mode = dry-run
wan = %s
%s
[ports]
# port de la passerelle émulée = interface Linux
%s

[safety]
# Retour arrière si le contrôleur reste injoignable après une application
check_seconds = 20
# Réseaux toujours autorisés vers cette machine, même si UniFi les bloque.
# Indispensable si vous l'administrez par le WAN. Exemple : 203.0.113.10/32
always_allow = %s

[guest]
# Le portail invité n'est pas géré. none : invités sans Internet ; all : tous autorisés
authorized = none
''' % (lay['wan'], 'wan2 = %s\n' % lay['wan2'] if wan2 else '',
       '\n'.join('%s = %s' % kv for kv in lay['ports'].items()), a.always_allow or ''))
    cfg = Config()
    os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
    ip = live[lan]['v4'][0].split('/')[0] if live[lan]['v4'] else '192.168.1.1'
    ports = lay['emulated']
    write(cfg.emulator_conf, '''[global]
pid_file = /run/tuxgate-inform.pid
disable_broadcast = True

[gateway]
device = %s
%sports = %s
lan_ip = %s
lan_mac = %s
url = %s
dhcp_lease_file = %s
dhcp_lease_format = dnsmasq
''' % (lay['device'], 'device_display = %s\nfirmware = %s\n' % (lay['display'], FIBER_FIRMWARE) if wan2 else '',
       json.dumps(ports), ip,
       live[lan]['mac'], url, cfg.path_in_state('dnsmasq.leases')))
    write(cfg.path_in_state('inform.env'), 'UNIFI_ADOPT_URL=%s\n' % url)
    systemctl('enable', *SERVICES)
    systemctl('restart', 'tuxgate-apply.service', 'tuxgate-inform.service')
    report_coexistence()
    log('''
Configuré en mode simulation : rien n'est modifié sur le réseau.
  1. Dans UniFi Network > Devices, adoptez la « Gateway Lite » (elle apparaît en moins d'une minute)
  2. tuxgate plan      montre ce qui serait appliqué
  3. tuxgate enable    applique et passe en pilotage réel''')


def current_plan(cfg):
    raw = Engine(cfg, log).received()
    if not raw:
        sys.exit('Aucune configuration reçue : la passerelle est-elle adoptée dans UniFi ?')
    return raw, Plan(raw, cfg)


def foreign_firewalls():
    """Tables d'autres outils (Docker, ufw...) qui bloquent le transit par défaut."""
    try:
        data = json.loads(net.run(['nft', '-j', 'list', 'chains']).stdout)['nftables']
    except ERRORS:
        return []
    return ['%s %s' % (c['chain']['family'], c['chain']['table']) for c in data if 'chain' in c
            and c['chain'].get('hook') in ('forward', 'input') and c['chain'].get('policy') == 'drop'
            and c['chain']['table'] != 'tuxgate']


def report_coexistence():
    """Name the other firewall managers found on this machine. -> what was found."""
    found = coexist.detect()
    for _, refused, message in found:
        log('! %s%s' % (message, ' (enable refuses it)' if refused else ''))
    return found


def resolver_conflict():
    """The distribution's dnsmasq listens on every address and keeps tuxgate's DNS and DHCP from starting."""
    if net.run(['systemctl', 'is-active', '--quiet', 'dnsmasq.service'], check=False).returncode:
        return None
    return ('dnsmasq.service of the distribution is running and can keep the DNS and DHCP of tuxgate from starting: '
            'sudo systemctl disable --now dnsmasq')


def cmd_plan(a):
    cfg = Config()
    _, plan = current_plan(cfg)
    log(plan.describe())
    if a.verbose:
        log('\n--- nftables ---\n%s\n--- dnsmasq ---\n%s' % (plan.nft, plan.dnsmasq))
    plan.validate(cfg.state_dir)
    log('Validation : correcte')
    for t in dict.fromkeys(foreign_firewalls()):
        log('! la table %s bloque par défaut : elle s\'ajoute aux règles UniFi et peut couper le routage' % t)
    conflict = resolver_conflict()
    if conflict and plan.dnsmasq:
        log('! ' + conflict)
    report_coexistence()


def cmd_enable(a):
    cfg = Config()
    cmd_plan(argparse.Namespace(verbose=False))
    found = coexist.detect()
    stop = coexist.refusal(found, ufw_handled=a.disable_ufw)
    if stop and not a.allow_other_firewall:
        sys.exit(stop)
    if not ask('Appliquer cette configuration au réseau de cette machine ?', a.yes):
        sys.exit(1)
    raw, plan = current_plan(cfg)
    ufw_file = cfg.path_in_state('ufw.json')
    turned_off = a.disable_ufw and coexist.ufw_active(found)
    if turned_off:
        failure = coexist.disable_ufw(ufw_file, log)
        if failure:
            sys.exit(failure)
    systemctl('stop', 'tuxgate-apply.service', check=False)
    ok = Engine(cfg, log).apply(raw)
    if turned_off and not ok:  # nothing applied: the machine keeps the firewall it had
        failure = coexist.restore_ufw(ufw_file, log)
        if failure:
            log('! ' + failure)
    if ok:
        set_mode('apply')
        systemctl('enable', '-q', *SERVICES)
        lan = cfg.ports[cfg.lan]
        set_lan_realif(cfg, next((x['name'] for x in plan.links if lan in x.get('members', [])), None))
    systemctl('restart', 'tuxgate-apply.service', 'tuxgate-inform.service')
    sys.exit(0 if ok else 1)


def cmd_restore(a):
    cfg = Config()
    if not ask('Retirer tout ce qu\'UniFi a configuré ici et repasser en simulation ?', a.yes):
        sys.exit(1)
    systemctl('stop', 'tuxgate-apply.service', check=False)
    set_mode('dry-run')
    Engine(cfg, log).teardown()
    failure = coexist.restore_ufw(cfg.path_in_state('ufw.json'), log)  # after the rules of tuxgate are gone
    if failure:
        log('! ' + failure)
    set_lan_realif(cfg, None)
    systemctl('restart', 'tuxgate-apply.service', 'tuxgate-inform.service', check=False)


def cmd_status(a):
    cfg = Config()
    cp = configparser.RawConfigParser()
    cp.read(cfg.emulator_conf)
    log('Mode          : %s' % cfg.mode)
    log('Contrôleur    : %s' % cp.get('gateway', 'url', fallback='?'))
    log('Adoptée       : %s' % ('oui' if cp.getboolean('gateway', 'is_adopted', fallback=False) else 'non'))
    st = read_json(cfg.path_in_state('status.json'), {})
    log('Dernier état  : %s (%s)' % (st.get('result', 'aucun'), st.get('at', '-')))
    if st.get('error'):
        log('Erreur        : %s' % st['error'])
    for w in st.get('warnings') or []:
        log('  ! ' + w)
    conflict = resolver_conflict()
    if conflict and cfg.mode == 'apply':
        log('  ! ' + conflict)
    for _, _, message in coexist.detect():
        log('  ! ' + message)


def cmd_run(a):
    cfg = Config()
    engine, stop = Engine(cfg, log), threading.Event()
    report_coexistence()  # once at start: the service keeps running whatever it finds
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.set())
    first = True
    while not stop.is_set():
        try:
            engine.tick(first)
            first = False
        except ERRORS as e:
            log('erreur : %s' % e)
        stop.wait(a.interval)


def cmd_apply(a):
    cfg = Config()
    raw, _ = current_plan(cfg)
    sys.exit(0 if Engine(cfg, log).apply(raw) else 1)


def cmd_install_server(a):
    arch = {'x86_64': 'x64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        sys.exit('Architecture non prise en charge par UniFi OS Server')
    if not shutil.which('podman'):
        sys.exit('podman est requis : apt install podman slirp4netns uidmap')
    with fetch(UOS_API % arch) as r:
        fw = json.load(r)['_embedded']['firmware'][0]
    url, want = fw['_links']['data']['href'], fw['sha256_checksum']
    if not url.startswith(UOS_HOSTS):
        sys.exit('URL inattendue : %s' % url)
    log('UniFi OS Server %s, %d Mo, depuis %s' % (fw['version'], fw['file_size'] // 10**6, url))
    if not ask('Télécharger et lancer l\'installateur d\'Ubiquiti (soumis à leurs conditions) ?', a.yes):
        sys.exit(1)
    cache = '/var/cache/tuxgate'
    os.makedirs(cache, mode=0o700, exist_ok=True)
    path, h = os.path.join(cache, 'unifi-os-server'), hashlib.sha256()
    with fetch(url) as r, open(path, 'wb') as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
            h.update(chunk)
    if h.hexdigest() != want:
        os.unlink(path)
        sys.exit('Somme SHA-256 incorrecte : fichier supprimé')
    log('SHA-256 vérifié')
    if a.download_only:
        log(path)
        return
    os.chmod(path, 0o700)
    code = subprocess.run([path]).returncode
    os.unlink(path)
    sys.exit(code)


def cmd_update_geoip(a):
    """Refresh the downloaded country database and category lists, then reload them. Quiet when neither is in use."""
    cfg = Config()
    lists = cfg.path_in_state('categories')
    changed = categories.refresh(lists)
    if safesearch.refresh(lists) or changed:
        print('Content filtering lists updated')
        net.run(['systemctl', 'try-restart', 'tuxgate-apply.service'], check=False)
    raw = read_json(cfg.path_in_state('last-good.json'), {})
    conf = ((raw.get('udapi') or {}).get('services') or {}).get('geoipFiltering') or {}
    if not cfg.geoip_download or not conf.get('enabled'):
        return
    if geoip.update(cfg.geoip_database, conf.get('countryList') or []):
        print('Country database updated')
        net.run(['systemctl', 'try-restart', 'tuxgate-apply.service'], check=False)


def main():
    p = argparse.ArgumentParser(prog='tuxgate', description='Linux piloté comme une passerelle UniFi')
    p.add_argument('--version', action='version', version=__version__)
    sub = p.add_subparsers(dest='cmd', required=True)

    def add(name, fn, text):
        s = sub.add_parser(name, help=text, description=text)
        s.set_defaults(fn=fn)
        return s
    s = add('setup', cmd_setup, 'configure les interfaces et le contrôleur (simulation)')
    s.add_argument('--wan')
    s.add_argument('--lan')
    s.add_argument('--wan2', help='second interface WAN : presents a gateway with two WANs (Gateway Fiber), see the README')
    s.add_argument('--controller', help='IP du contrôleur ou URL inform')
    s.add_argument('--always-allow', help='réseaux toujours autorisés vers cette machine')
    s.add_argument('-y', '--yes', action='store_true')
    s = add('plan', cmd_plan, 'montre ce qui serait appliqué')
    s.add_argument('-v', '--verbose', action='store_true')
    s = add('enable', cmd_enable, 'applique et passe en pilotage réel')
    s.add_argument('-y', '--yes', action='store_true')
    s.add_argument('--allow-other-firewall', action='store_true',
                   help='enable even though ufw or firewalld is active (their rules stack on the UniFi ones)')
    s.add_argument('--disable-ufw', action='store_true',
                   help='turn ufw off (tuxgate restore turns it on again); its rules are not imported')
    add('restore', cmd_restore, 'retire tout et revient en simulation').add_argument('-y', '--yes', action='store_true')
    add('status', cmd_status, 'état actuel')
    add('update-geoip', cmd_update_geoip, 'update the country database and category lists (used by tuxgate-geoip.timer)')
    s = add('install-server', cmd_install_server, 'télécharge et installe UniFi OS Server')
    s.add_argument('--download-only', action='store_true')
    s.add_argument('-y', '--yes', action='store_true')
    add('apply', cmd_apply, 'applique une fois (utilisé par les tests)')
    add('run', cmd_run, 'service').add_argument('--interval', type=float, default=10)
    a = p.parse_args()
    try:
        if a.cmd != 'install-server' and os.geteuid() != 0:
            sys.exit('À lancer en root')
        a.fn(a)
    except ConfigError as e:
        sys.exit('Configuration : %s' % e)
    except ERRORS as e:
        sys.exit('Erreur : %s' % e)


if __name__ == '__main__':
    main()
