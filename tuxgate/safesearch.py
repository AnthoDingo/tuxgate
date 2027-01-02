"""Safe Search of UniFi's content filtering: the search engines publish addresses that force it.

A network redirects the engine's own names to those addresses, by DNS. The addresses, and for Google the list of its
national domains, are fetched when first enabled and refreshed weekly (tuxgate-geoip.timer), like the category lists.

https://support.google.com/a/answer/186669 (Google), https://support.google.com/a/answer/6214622 (YouTube),
https://www.bing.com/webmasters/help/forcesafesearch (Bing)
"""
import http.client
import ipaddress
import json
import os
import re
import socket
import tempfile
import time
import urllib.request

from .geoip import Unavailable

TARGETS = {'google': 'forcesafesearch.google.com', 'youtube': 'restrict.youtube.com', 'bing': 'strict.bing.com'}
HOSTS = {'youtube': ['www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com',
                     'www.youtube-nocookie.com'],
         'bing': ['www.bing.com']}
GOOGLE_DOMAINS = 'https://www.google.com/supported_domains'  # one ".google.tld" per line
GOOGLE_DOMAIN = re.compile(r'\.google\.[a-z]{2,3}(\.[a-z]{2})?')
MIN_GOOGLE_DOMAINS = 100  # fewer: an error page or a truncated file
MAX_SIZE = 65536
MAX_AGE = 7 * 86400


def _google_hosts():
    try:
        with urllib.request.urlopen(GOOGLE_DOMAINS, timeout=60) as r:
            data = r.read(MAX_SIZE + 1)
    except (OSError, http.client.HTTPException) as e:
        raise Unavailable('Google domain list download failed: %s' % e)
    lines = data.decode('ascii', 'replace').split() if len(data) <= MAX_SIZE else []
    hosts = sorted({'www' + line for line in lines if GOOGLE_DOMAIN.fullmatch(line)})
    if len(hosts) < MIN_GOOGLE_DOMAINS:
        raise Unavailable('Google domain list download: not a usable list')
    return hosts


def _addresses(name):
    """-> the public addresses of `name`, at least one IPv4."""
    try:
        found = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
    except (OSError, ValueError) as e:
        raise Unavailable('Safe Search: %s cannot be resolved: %s' % (name, e))
    found = sorted((a for a in found if a.is_global), key=lambda a: (a.version, a))
    if not any(a.version == 4 for a in found):  # a resolver that already blocks or rewrites it
        raise Unavailable('Safe Search: no public IPv4 address for %s' % name)
    return [str(a) for a in found]


def _path(directory, engine):
    return os.path.join(directory, 'safesearch-%s.json' % engine)


def update(directory, engine):
    """Fetch the names and addresses of `engine`. -> True if they changed."""
    data = {'hosts': _google_hosts() if engine == 'google' else HOSTS[engine],
            'addresses': _addresses(TARGETS[engine])}
    text = json.dumps(data)
    path = _path(directory, engine)
    try:
        with open(path) as f:
            if f.read() == text:
                os.utime(path)
                return False
    except FileNotFoundError:
        pass
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.replace(tmp, path)
    return True


def load(directory, engine):
    """-> (names to redirect, addresses to answer), fetched first if needed."""
    path = _path(directory, engine)
    if not os.path.exists(path):
        update(directory, engine)
    with open(path) as f:
        data = json.load(f)
    return data['hosts'], data['addresses']


def refresh(directory):
    """Renew what is in use and older than a week. -> True if something changed."""
    changed = False
    for engine in sorted(TARGETS):
        path = _path(directory, engine)
        if os.path.exists(path) and time.time() - os.path.getmtime(path) > MAX_AGE:
            try:
                changed = update(directory, engine) or changed
            except Unavailable as e:  # the previous names and addresses stay in use
                print(e)
    return changed
