"""Other firewall managers on the same machine: ufw, firewalld, iptables rules.

Their chains and tuxgate's live side by side in the kernel, at the same hook and priority: every chain is
evaluated and a drop or reject in any of them wins. An active ufw or firewalld therefore changes what the UniFi
rules mean (a DROP policy on forward stops the routing, an opened port contradicts a closed one), so enabling
the gateway is refused while one of them is active, unless the operator accepts it explicitly.
tuxgate never changes them."""
import subprocess

from . import net

# what to tell the operator for each manager that is refused
REMEDY = {
    'ufw': 'sudo ufw disable',
    'firewalld': 'sudo systemctl disable --now firewalld',
}


def _run(cmd):
    """-> the standard output of a command that succeeded, or None (missing, failed, timed out)."""
    try:
        res = net.run(cmd, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout if res.returncode == 0 else None


def _rules(text):
    """Rules of an iptables-save listing that do not belong to ufw (reported on its own)."""
    return [x for x in (text or '').splitlines() if x.startswith('-A ')
            and not x.split()[1].lower().startswith('ufw') and ' -j ufw' not in x.lower()]


def detect():
    """-> [(kind, refused, message)]: kind is ufw, firewalld or iptables; refused is True when it must stop
    the gateway from being enabled."""
    out = []
    status = _run(['ufw', 'status'])
    if status and any(x.strip().lower() == 'status: active' for x in status.splitlines()):
        out.append(('ufw', True, 'ufw is active: its rules stack on top of the UniFi firewall'))
    if (_run(['systemctl', 'is-active', 'firewalld']) or '').strip() == 'active':
        out.append(('firewalld', True, 'firewalld is active: its rules stack on top of the UniFi firewall'))
    count = len(_rules(_run(['iptables-save']))) + len(_rules(_run(['ip6tables-save'])))
    if count:
        out.append(('iptables', False, '%d iptables rule(s) outside ufw: they stack on top of the UniFi firewall'
                    % count))
    return out


def refusal(findings):
    """-> the message that stops `enable`, or None."""
    names = [k for k, refused, _ in findings if refused]
    if not names:
        return None
    return ('Refused: %s active on this machine. Its rules would stack on top of the UniFi firewall and could '
            'cut the routing or contradict the UniFi rules. Turn %s off (%s), or accept the risk with '
            '--allow-other-firewall.' % (' and '.join(names), 'it' if len(names) == 1 else 'them',
                                         '; '.join(REMEDY[k] for k in names)))
