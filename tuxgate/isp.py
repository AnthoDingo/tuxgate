"""The Internet line of each WAN: the name of its provider, and UniFi's speed test.

The provider is what the lookup service of UniFi gateways says about the public address the WAN goes out with, so
the controller shows what it would show for one. That service is not documented for other devices: when it does not
answer, ipinfo.io is asked instead. The request leaves through the WAN's own interface, so each WAN is told apart, and the name of the service is asked
to the DNS servers set for that WAN in UniFi (the system's resolver when there are none);
it is made at most every few hours, and "[isp] lookup = no" in gw.conf turns it off.

The speed test is speedtest-cli, run when the controller asks for it, through the interface of the WAN it asks about.

The controller gets the provider in `geo_info`, per WAN. The vendored emulator cannot detect it and its speed test
would stop the informs for half a minute and write into a read-only directory: both are completed here.
"""
import http.client
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from . import wan as wans_of

EVERY = 6 * 3600  # seconds an answer is kept
RETRY = 600  # seconds before asking again after a failure
MAX_ANSWER = 4096
# speedtest-cli cannot choose an interface (its --source only sets an address, which does not change the route):
# every socket it opens is tied to the one given as first argument (needs root)
BOUND = '''import socket, sys
dev = sys.argv.pop(1).encode() + bytes(1)
class Bound(socket.socket):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.family in (socket.AF_INET, socket.AF_INET6):
            self.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev)
socket.socket = Bound
import json, speedtest
def step(**values):
    print(json.dumps(values), flush=True)
test = speedtest.Speedtest()
test.get_best_server()
step(server=test.results.server, ping=test.results.ping)
step(download=test.download())
step(upload=test.upload())
'''
LIMIT = 120  # seconds a speed test may take


class _BoundHTTPS(http.client.HTTPSConnection):
    """HTTPS through one interface, whatever the default route says (needs root)."""

    def __init__(self, dev, host, address=None):
        super().__init__(host, timeout=8)
        self.dev, self.address = dev, address

    def connect(self):
        address = (self.address, self.port) if self.address else \
            socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.dev.encode() + b'\0')
            sock.connect(address)
            context = ssl.create_default_context()
            context.set_alpn_protocols(['http/1.1'])  # refused (406) without it
            self.sock = context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _text(value):
    return ''.join(c for c in value if c.isprintable())[:64].strip() if isinstance(value, str) else ''


def parse_ubiquiti(body):
    """geo.svc.ui.com's answer -> the controller's geo_info entry, or None when it names no provider."""
    try:
        data = json.loads(body)
        name = _text(data.get('isp')) or _text(data.get('organization'))
        if not name:
            return None
        out = {'isp_name': name, 'isp_organization': _text(data.get('organization')) or name}
        for key in ('city', 'country_code', 'country_name', 'continent_code', 'timezone'):
            if _text(data.get(key)):
                out[key] = _text(data.get(key))
        for key in ('asn', 'latitude', 'longitude', 'accuracy'):
            if type(data.get(key)) in (int, float):
                out[key] = data[key]
        if data.get('address'):
            out['address'] = str(ipaddress.ip_address(data['address']))
        return out
    except (ValueError, TypeError, AttributeError):
        return None


def parse_ipinfo(body):
    """ipinfo.io's answer -> the same entry, with the fewer fields it has."""
    try:
        data = json.loads(body)
        org = _text(data.get('org'))
        number, _, name = org.partition(' ')
        if not (number[:2] == 'AS' and number[2:].isdigit()):
            number, name = '', org
        if not name:
            return None
        out = {'isp_name': name, 'isp_organization': name}
        if number:
            out['asn'] = int(number[2:])
        if _text(data.get('city')):
            out['city'] = _text(data.get('city'))
        if data.get('ip'):
            out['address'] = str(ipaddress.ip_address(data['ip']))
        return out
    except (ValueError, TypeError, AttributeError):
        return None


SERVICES = (('geo.svc.ui.com', '/geo', parse_ubiquiti), ('ipinfo.io', '/json', parse_ipinfo))


def _past_name(data, at):
    """-> the offset after the name that starts at `at` of a DNS message."""
    while data[at]:
        if data[at] & 0xC0:  # a pointer to a name written earlier
            return at + 2
        at += data[at] + 1
    return at + 1


def first_address(data):
    """-> the first IPv4 address of a DNS answer, or None."""
    try:
        questions, answers = struct.unpack('>HH', data[4:8])
        at = 12
        for _ in range(questions):
            at = _past_name(data, at) + 4
        for _ in range(answers):
            at = _past_name(data, at)
            kind, _, _, size = struct.unpack('>HHIH', data[at:at + 10])
            at += 10
            if kind == 1 and size == 4 and len(data) >= at + 4:
                return str(ipaddress.IPv4Address(data[at:at + 4]))
            at += size
    except (IndexError, struct.error):
        pass
    return None


def resolve(dev, servers, host, query=wans_of.dns_query):
    """-> the address of `host` according to the first of `servers` that answers through `dev`, or None."""
    for server in servers:
        data = query(dev, server, host)
        address = first_address(data) if data else None
        if address:
            return address
    return None


def wan_dns(provisioned):
    """-> {emulated port: [IPv4 DNS servers]} of the WANs, from the configuration UniFi sent ('' : for any WAN)."""
    out = {}
    try:
        entries = json.loads(provisioned)['udapi']['system']['dnsServers']
        for entry in entries:
            try:
                address = str(ipaddress.IPv4Address(entry['address']))
            except (KeyError, ValueError, TypeError):
                continue
            out.setdefault(str(entry.get('interface') or '').split('.')[0], []).append(address)
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}
    return out


def _ask(dev, host, path, servers=()):
    """-> the body of the answer, or None."""
    connection = _BoundHTTPS(dev, host, resolve(dev, servers, host))
    try:
        connection.request('GET', path, headers={'Accept': 'application/json', 'User-Agent': 'tuxgate'})
        response = connection.getresponse()
        return response.read(MAX_ANSWER) if response.status == 200 else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def lookup(dev, servers=(), ask=_ask):
    for host, path, parse in SERVICES:
        body = ask(dev, host, path, servers)
        answer = parse(body) if body else None
        if answer:
            return answer
    return None


def _background(work):
    threading.Thread(target=work, daemon=True).start()


def default_devices():
    """-> interfaces that have an IPv4 default route."""
    res = subprocess.run(['ip', '-j', '-4', 'route', 'show', 'default'], capture_output=True, text=True, timeout=5)
    return [r['dev'] for r in json.loads(res.stdout or '[]') if r.get('dev')]


class Providers:
    """The last known provider of each interface. Asking happens aside: an inform never waits for the network."""

    def __init__(self, ask=lookup, clock=time.monotonic, start=_background):
        self.ask, self.clock, self.start = ask, clock, start
        self.known, self.due, self.busy = {}, {}, set()

    def __call__(self, dev, servers=()):
        key = (dev, tuple(servers))  # other DNS servers in UniFi: ask again at once
        if key not in self.busy and self.clock() >= self.due.get(key, 0):
            self.busy.add(key)
            self.start(lambda: self._refresh(key))
        return self.known.get(dev)

    def _refresh(self, key):
        answer = None
        try:
            answer = self.ask(*key)
        finally:
            if answer:
                self.known[key[0]] = answer  # a failure keeps the previous answer
            self.due[key] = self.clock() + (EVERY if answer else RETRY)
            self.busy.discard(key)


def add(payload, ports, providers, routed, dns=None):
    """Put the provider of each WAN of `ports` in the inform. `routed`: the interfaces with a default route; a WAN
    behind a VLAN goes out through "<port>.<vlan>". A name set by hand in the emulator's config is kept."""
    for port in ports:
        real = port.get('realif')
        if str(port.get('type')).lower() != 'wan' or not real:
            continue
        dev = next((d for d in routed if d == real or d.startswith(real + '.')), None)
        servers = (dns or {}).get(port.get('ifname')) or (dns or {}).get('') or ()
        answer = providers(dev, servers) if dev else None
        if answer:
            payload.setdefault('geo_info', {}).setdefault(str(port.get('name')), answer)


def target(ports, routed, asked=None):
    """-> (interface, emulated port) the speed test goes through: the WAN of the port `asked` by the controller, or
    else the one of the default route. None when there is no such WAN."""
    wans = [p for p in ports if str(p.get('type')).lower() == 'wan' and p.get('realif')]
    if asked:
        wans = [p for p in wans if p.get('ifname') == asked]
    for dev in routed:
        for port in wans:
            if dev == port['realif'] or dev.startswith(port['realif'] + '.'):
                return dev, port.get('ifname')
    # a WAN asked by name is measured even without a default route: the failure then says why
    return (wans[0]['realif'], asked) if asked and wans else None


def _sample(mbit):
    """One point of the curve of the controller's speed test window: it counts in hundredths of Mbit/s."""
    return [{'records': [[int(time.time() * 1000), int(round(mbit * 100))]]}]


def _server(server):
    """The test server as a UniFi gateway describes it: the controller's window names its provider and country."""
    return {'provider': _text(server.get('sponsor')), 'provider_url': _text(server.get('url')).rsplit('/speedtest/', 1)[0],
            'city': _text(server.get('name')), 'country': _text(server.get('country')), 'cc': _text(server.get('cc'))}


def describe(payload, test):
    """Complete the speed test of the inform, step by step as a UniFi gateway does: the server once chosen, then the
    download rate while the upload is measured, then both. The controller files a result under the interface of its
    WAN and ignores one that names none; its window only shows rates it has seen arrive as samples
    ("download-progress", then "upload-progress" in an inform without the former). State codes: 0 not started,
    1 under way, 2 done, 3 failed."""
    status = payload.get('speedtest-status')
    if not isinstance(status, dict) or not test.wan:
        return
    status['interface_name'] = test.wan
    now = dict(test.progress)
    if test.failed:
        status.update(status_summary=3, status_ping=3, status_download=3, status_upload=3)
        return
    if not test.running() and not test.result:
        return  # no test asked since the service started: the last result, as the emulator reads it
    status.update(status_summary=1, status_ping=1, status_download=1, status_upload=0, xput_download=0,
                  xput_upload=0, latency=0, rundate=0)
    if now.get('server'):
        status.update(server=_server(now['server']), latency=int(now.get('ping', 0)), status_ping=2)
    if 'download' not in now:
        return
    down = now['download'] / 1e6
    status.update(xput_download=down, status_download=2, status_upload=1)
    if test.result and test.reported:
        up = test.result['upload'] / 1e6
        status.update({'xput_upload': up, 'upload-progress': _sample(up), 'status_upload': 2, 'status_summary': 2,
                       'rundate': test.finished})
    else:
        status['download-progress'] = _sample(down)
    test.reported = True


def last_tested(path):
    """-> the emulated port of the last result kept in `path`, or None."""
    try:
        with open(path) as f:
            return json.load(f).get('interface_name')
    except (OSError, ValueError, AttributeError):
        return None


def run_speedtest(path, log, dev, wan, progress, popen=subprocess.Popen):
    """Measure through `dev`, adding each step to `progress` as it comes, and put the result, for the port `wan`, in
    `path`. -> the result, or None; a failure keeps the previous one."""
    timer = None
    try:
        with tempfile.TemporaryFile('w+') as errors:
            child = popen([sys.executable, '-I', '-c', BOUND, dev], stdout=subprocess.PIPE, stderr=errors, text=True)
            timer = threading.Timer(LIMIT, child.kill)
            timer.start()
            for line in child.stdout:
                progress.update(json.loads(line))
            if child.wait():
                errors.seek(0)
                log('Speed test failed: %s' % errors.read().strip()[-300:])
                return None
        result = {k: float(progress[k]) for k in ('download', 'upload', 'ping')}
        if not (result['download'] > 0 and result['upload'] > 0):  # a transfer that did not happen
            log('Speed test failed: nothing was transferred one way')
            return None
        result['interface_name'] = wan
        with tempfile.NamedTemporaryFile('w', dir=os.path.dirname(path) or '.', delete=False) as f:
            json.dump(result, f)
        os.replace(f.name, path)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError) as e:
        log('Speed test failed: %s' % e)
        return None
    finally:
        if timer:
            timer.cancel()
    log('Speed test through %s: %.0f Mbit/s down, %.0f Mbit/s up, %.0f ms'
        % (dev, result['download'] / 1e6, result['upload'] / 1e6, result['ping']))
    return result


class SpeedTest:
    """One speed test at a time, aside from the informs. `wan`: the port of the test under way or last made;
    `result`, `failed`: the outcome of the last one asked since the service started."""

    def __init__(self, path, log, start=_background, work=run_speedtest):
        self.path, self.log, self.start, self.work = path, log, start, work
        self.lock = threading.Lock()
        self.wan = last_tested(path)
        self.result, self.failed, self.reported = None, False, False
        self.progress, self.finished = {}, 0

    def running(self):
        return self.lock.locked()

    def __call__(self, dev, wan):
        if not self.lock.acquire(blocking=False):
            self.log('Speed test already running')
            return
        self.wan, self.result, self.failed, self.reported = wan, None, False, False
        self.progress = {}

        def job():
            try:
                self.result = self.work(self.path, self.log, dev, wan, self.progress)
                self.finished = int(time.time())
            finally:
                self.failed = not self.result
                self.lock.release()
        self.start(job)
