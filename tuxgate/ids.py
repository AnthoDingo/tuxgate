"""Intrusion detection (services/idsIps) with the distribution's Suricata, listening passively.

A UniFi gateway in "alert" mode runs Suricata on copies of the local networks' packets; tuxgate does the same, with
Suricata's own configuration and the rules suricata-update maintains (daily, see tuxgate-rules.timer).
Nothing is ever blocked here: what UniFi would block is reported as a warning, and a problem with Suricata never
stops the rest of the configuration.
"""
import os
import shutil

from . import net

SERVICE = 'tuxgate-suricata.service'
RULES_SERVICE = 'tuxgate-rules.service'
RULES = '/var/lib/suricata/rules/suricata.rules'


def wanted(udapi, ifmap, links, warnings):
    """-> Suricata's command-line arguments, or None."""
    conf = (udapi.get('services') or {}).get('idsIps') or {}
    if not conf.get('enabled'):
        return None
    # UniFi Network 11 names the categories and puts the blocking in "mode"; older forms give an action per signature
    if 'blocking' in str(conf.get('mode')) or any(isinstance(s, dict) and s.get('action') != 'alert'
                                                  for s in conf.get('signatures') or []):
        warnings.append('IDS/IPS: blocking is not handled, Suricata only reports')
    for key, what in (('tor', 'Tor'), ('alien', 'IP reputation')):
        if conf.get(key):
            warnings.append('IDS/IPS: the %s address block list is not applied' % what)
    if conf.get('suppress'):
        warnings.append('IDS/IPS: suppressed signatures are not handled, they are still reported')
    devs = []
    for uid in conf.get('interfaces') or []:
        if isinstance(uid, dict):  # UniFi Network 11: {"id": "br0"}
            uid = uid.get('id')
        try:
            devs.append(ifmap(str(uid)))
        except KeyError:
            warnings.append('IDS/IPS: unknown interface %s, not inspected' % str(uid)[:30])
    # HOME_NET: every local network (the addresses went through ipaddress: nothing else can be injected)
    home = sorted({a for x in links if x['kind'] == 'bridge' or x['name'] in devs
                   for a in x['addrs'] + x.get('addrs6', [])})
    if not devs or not home:
        warnings.append('IDS/IPS: no local network to inspect')
        return None
    return ' '.join(['--pcap=' + d for d in sorted(set(devs))] +
                    ['--set', 'vars.address-groups.HOME_NET=[%s]' % ','.join(home)])


def apply(args, env_path, log, write):
    """Start, restart or stop Suricata. -> non-fatal failures."""
    if not args:
        if os.path.exists(env_path):
            net.run(['systemctl', 'stop', SERVICE], check=False)
            os.unlink(env_path)
        return []
    if not shutil.which('suricata'):
        return ['IDS/IPS: suricata is not installed, nothing is inspected']
    failed = []
    text = 'SURICATA_ARGS=%s\n' % args
    try:
        with open(env_path) as f:
            same = f.read() == text
    except FileNotFoundError:
        same = False
    # loading the rules takes a while: a running Suricata with the same settings is left alone
    if not same or net.run(['systemctl', 'is-active', '--quiet', SERVICE], check=False).returncode:
        write(env_path, text)
        log('IDS/IPS: starting Suricata')
        res = net.run(['systemctl', 'restart', SERVICE], check=False)
        if res.returncode:
            failed.append('IDS/IPS: %s did not start: %s' % (SERVICE, res.stderr.strip()))
    if not os.path.exists(RULES):  # first use: do not wait for the timer
        net.run(['systemctl', 'start', '--no-block', RULES_SERVICE], check=False)
        failed.append('IDS/IPS: no rules yet, downloading them in the background (journalctl -u %s)' % RULES_SERVICE)
    return failed
