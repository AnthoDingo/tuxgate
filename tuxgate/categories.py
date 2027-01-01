"""Content categories of UniFi's DNS filtering, approximated with public domain lists.

UniFi classifies domains in Ubiquiti's cloud, which cannot be used here: a few common categories are blocked with
third-party lists instead, downloaded when first enabled and refreshed weekly (tuxgate-geoip.timer). Their content
differs from Ubiquiti's. Every other category stays refused.

Both sources are under the MIT license: https://github.com/StevenBlack/hosts and
https://github.com/blocklistproject/Lists
"""
import http.client
import os
import re
import tempfile
import time
import urllib.request

from .geoip import Unavailable

STEVENBLACK = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/%s-only/hosts'
BLOCKLIST = 'https://blocklistproject.github.io/Lists/%s.txt'
URLS = {
    'ADULT': STEVENBLACK % 'porn',
    'PORNOGRAPHY': STEVENBLACK % 'porn',
    'GAMBLING': STEVENBLACK % 'gambling',
    'SOCIAL_NETWORKS': STEVENBLACK % 'social',
    'ADVERTISEMENT': BLOCKLIST % 'ads',
    'PHISHING': BLOCKLIST % 'phishing',
}
MAX_SIZE = 32 * 1024 * 1024
MIN_DOMAINS = 500  # fewer: an error page or a truncated file, not a list
MAX_AGE = 7 * 86400
# strict: these names are written into a dnsmasq configuration. At least one dot, and no bare address
NAME = re.compile(r'(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{0,62}')
NOT_BLOCKED = {'localhost.localdomain'}


def parse(data):
    """-> set of domains of a hosts file ("0.0.0.0 name" lines); anything else is ignored."""
    out = set()
    for line in data.decode('utf-8', 'replace').splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 2 and fields[0] in ('0.0.0.0', '127.0.0.1'):
            name = fields[1].lower().rstrip('.')
            if NAME.fullmatch(name) and name not in NOT_BLOCKED:
                out.add(name)
    return out


def _path(directory, category):
    return os.path.join(directory, category + '.txt')


def update(directory, category):
    """Download the list of `category`, checked before it replaces the old one. -> True if it changed."""
    try:
        with urllib.request.urlopen(URLS[category], timeout=60) as r:
            data = r.read(MAX_SIZE + 1)
    except (OSError, http.client.HTTPException) as e:
        raise Unavailable('%s list download failed: %s' % (category, e))
    domains = parse(data) if len(data) <= MAX_SIZE else set()
    if len(domains) < MIN_DOMAINS:
        raise Unavailable('%s list download: not a usable list' % category)
    text = '\n'.join(sorted(domains)) + '\n'
    path = _path(directory, category)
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


def load(directory, category):
    """-> set of the domains of `category`, downloaded first if needed."""
    path = _path(directory, category)
    if not os.path.exists(path):
        update(directory, category)
    with open(path) as f:
        return {line for line in f.read().split('\n') if NAME.fullmatch(line)}


def refresh(directory):
    """Renew the lists in use that are older than a week. -> True if one changed."""
    changed = False
    for category in sorted(URLS):
        path = _path(directory, category)
        if os.path.exists(path) and time.time() - os.path.getmtime(path) > MAX_AGE:
            try:
                changed = update(directory, category) or changed
            except Unavailable as e:  # the previous list stays in use
                print(e)
    return changed
