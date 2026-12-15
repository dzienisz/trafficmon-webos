#!/usr/bin/env python
# trafficmon.py - per-remote-host byte counter for a rooted webOS TV.
#
# Counts IPv4/IPv6 bytes in/out per remote IP on one interface, classifies each
# remote as lan/multicast/wan, names it from DNS answers and TLS SNI seen on the
# wire, and appends per-minute JSON lines to a daily log. A tiny built-in HTTP
# server answers questions about the data as JSON: on a Unix socket that only
# root can open (the app's Luna service asks there), and, only when asked for
# with --http, on a TCP port for browsers on the home network.
#
# Runs on the TV's stock Python 2.7 (no argparse/logging/unittest there); it is
# also valid Python 3 so the tests can run on a development machine.
#
# Usage: trafficmon.py [-i auto] [-d /var/lib/trafficmon] [-f 60]
#                      [--socket /var/run/trafficmon.sock] [--http 8899]
#                      [--keep-days 90]
#        trafficmon.py --report [-d /var/lib/trafficmon] [--hours 24]
import binascii
import collections
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

VERSION = '0.5.0'
ETH_P_ALL = 0x0003
MAX_NAMES = 4000
MAX_HOSTS = 250  # rows in one summary; the totals cover every host
# the boot link the app's service makes; it points into the app's folder
HOOK = '/var/lib/webosbrew/init.d/95-trafficmon'
RUNNING = True
STARTED = time.time()
LIVE = {'since': 0, 'hosts': []}
RATE = {'tx': 0, 'rx': 0}       # bytes per second over the last few seconds
NAMES = collections.OrderedDict()  # ip -> hostname, oldest first
INFO = {'iface': None, 'socket': None}  # socket: (path, inode) of the Unix socket
SOCKETS = []  # see keep()


def _stop(signum, frame):
    global RUNNING
    RUNNING = False


def local_ips(iface):
    ips = set()
    try:
        import fcntl
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            ips.add(socket.inet_ntoa(fcntl.ioctl(
                s.fileno(), 0x8915,  # SIOCGIFADDR
                struct.pack('256s', iface[:15].encode()))[20:24]))
        finally:
            s.close()
    except Exception:
        pass
    try:
        with open('/proc/net/if_inet6') as f:
            for line in f:
                parts = line.split()
                if len(parts) == 6 and parts[5] == iface:
                    ips.add(socket.inet_ntop(
                        socket.AF_INET6, binascii.unhexlify(parts[0])))
    except Exception:
        pass
    return ips


def keep(sock):
    """Note a long-lived socket and have it closed when the daemon starts itself again.

    A plain close() is not enough for that: a thread blocked in accept() keeps
    the listening socket open, and the new process could not bind the port.
    """
    try:
        import fcntl
        fcntl.fcntl(sock.fileno(), fcntl.F_SETFD,
                    fcntl.fcntl(sock.fileno(), fcntl.F_GETFD) | fcntl.FD_CLOEXEC)
    except Exception:
        pass
    SOCKETS.append(sock)
    return sock


def default_iface():
    """The interface of the default route (IPv4, else IPv6), or None."""
    try:
        with open('/proc/net/route') as f:
            for line in f:
                parts = line.split()
                if len(parts) > 2 and parts[1] == '00000000':
                    return parts[0]
    except (IOError, OSError):
        pass
    try:
        with open('/proc/net/ipv6_route') as f:
            for line in f:
                parts = line.split()
                if len(parts) == 10 and parts[0] == '0' * 32 and parts[1] == '00' \
                        and parts[9] != 'lo':
                    return parts[9]
    except (IOError, OSError):
        pass
    return None


def lan_prefixes(ips):
    """The /64 networks of this host's own global IPv6 addresses.

    Another device at home has a public IPv6 address too; it is on the home
    network all the same.
    """
    out = set()
    for ip in ips:
        if ':' in ip and not ip.startswith('fe80'):
            out.add(socket.inet_pton(socket.AF_INET6, ip)[:8])
    return out


def classify(ip, lan6=()):
    if ':' in ip:
        if ip.startswith('ff'):
            return 'multicast'
        if ip.startswith('fe80') or ip.startswith('fc') or ip.startswith('fd'):
            return 'lan'
        if lan6 and socket.inet_pton(socket.AF_INET6, ip)[:8] in lan6:
            return 'lan'
        return 'wan'
    o = [int(x) for x in ip.split('.')]
    if o[0] >= 224:
        return 'multicast'
    if o[0] == 10 or o[0] == 127 or (o[0] == 172 and 16 <= o[1] <= 31) \
            or (o[0] == 192 and o[1] == 168) or (o[0] == 169 and o[1] == 254):
        return 'lan'
    return 'wan'


def parse(frame, local):
    """Parse an Ethernet frame (a bytearray).

    Returns dict(remote, dir, n, proto, sport, dport, l4) for a packet between
    this host and a remote one, else None.
    """
    if len(frame) < 14:
        return None
    eth = struct.unpack('!H', frame[12:14])[0]
    off = 14
    if eth in (0x8100, 0x88a8):  # VLAN tags
        if len(frame) < 18:
            return None
        eth = struct.unpack('!H', frame[16:18])[0]
        off = 18
    if eth == 0x0800 and len(frame) >= off + 20:
        ihl = (frame[off] & 0x0f) * 4
        n = struct.unpack('!H', frame[off + 2:off + 4])[0]
        proto = frame[off + 9]
        src = socket.inet_ntoa(bytes(frame[off + 12:off + 16]))
        dst = socket.inet_ntoa(bytes(frame[off + 16:off + 20]))
        l4 = off + ihl
    elif eth == 0x86dd and len(frame) >= off + 40:
        n = struct.unpack('!H', frame[off + 4:off + 6])[0] + 40
        proto = frame[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, bytes(frame[off + 8:off + 24]))
        dst = socket.inet_ntop(socket.AF_INET6, bytes(frame[off + 24:off + 40]))
        l4 = off + 40
    else:
        return None
    sport = dport = 0
    if proto in (6, 17) and len(frame) >= l4 + 4:
        sport, dport = struct.unpack('!HH', frame[l4:l4 + 4])
    if src in local:
        remote, direction = dst, 'tx'
    elif dst in local:
        remote, direction = src, 'rx'
    else:
        return None
    return {'remote': remote, 'dir': direction, 'n': n, 'proto': proto,
            'sport': sport, 'dport': dport, 'l4': l4}


def clean_name(raw):
    """A host name from the wire as lower-case text, or None if it is not one."""
    try:
        name = bytes(raw).decode('ascii').lower().rstrip('.')
    except (UnicodeDecodeError, ValueError):
        return None
    if not name or len(name) > 253:
        return None
    for ch in name:
        if not (ch.isalnum() or ch in '-._'):
            return None
    return name


def dns_name(msg, off):
    """Decode a (possibly compressed) DNS name at msg[off:]."""
    labels = []
    jumps = 0
    while True:
        if off >= len(msg) or jumps > 20:
            return None
        ln = msg[off]
        if ln == 0:
            return clean_name(b'.'.join(labels))
        if ln & 0xc0 == 0xc0:
            if off + 1 >= len(msg):
                return None
            off = ((ln & 0x3f) << 8) | msg[off + 1]
            jumps += 1
            continue
        off += 1
        if off + ln > len(msg):
            return None
        labels.append(bytes(msg[off:off + ln]))
        off += ln


def dns_skip_name(msg, off):
    while True:
        ln = msg[off]
        if ln == 0:
            return off + 1
        if ln & 0xc0 == 0xc0:
            return off + 2
        off += 1 + ln


def sniff_dns(msg):
    """Map the A/AAAA answers of a DNS response to the name that was asked for.

    The question name is what the TV wanted to reach; the owner name of an
    address record is often only the CDN at the end of a CNAME chain.
    """
    out = {}
    if len(msg) < 12 or not msg[2] & 0x80:  # too short, or a query
        return out
    try:
        qd, an = struct.unpack('!HH', msg[4:8])
        off = 12
        asked = None
        for i in range(qd):
            if i == 0:
                asked = dns_name(msg, off)
            off = dns_skip_name(msg, off) + 4
        for _ in range(an):
            owner = dns_name(msg, off)
            off = dns_skip_name(msg, off)
            if off + 10 > len(msg):
                break
            rtype, _cls, _ttl, rdlen = struct.unpack('!HHIH', msg[off:off + 10])
            rdata = bytes(msg[off + 10:off + 10 + rdlen])
            off += 10 + rdlen
            name = asked or owner
            if not name or len(rdata) != rdlen:
                continue
            if rtype == 1 and rdlen == 4:
                out[socket.inet_ntoa(rdata)] = name
            elif rtype == 28 and rdlen == 16:
                out[socket.inet_ntop(socket.AF_INET6, rdata)] = name
    except (IndexError, struct.error, ValueError):
        pass
    return out


def sniff_sni(data):
    """Server name from a TLS ClientHello (the start of a TCP payload), or None."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return None
        off = 5 + 4 + 2 + 32            # record header, handshake header, version, random
        off += 1 + data[off]            # session id
        off += 2 + struct.unpack('!H', data[off:off + 2])[0]  # cipher suites
        off += 1 + data[off]            # compression methods
        end = off + 2 + struct.unpack('!H', data[off:off + 2])[0]
        off += 2
        while off + 4 <= min(end, len(data)):
            etype, elen = struct.unpack('!HH', data[off:off + 4])
            off += 4
            if etype == 0:              # server_name: list length, type, name length, name
                if data[off + 2] != 0:
                    return None
                nlen = struct.unpack('!H', data[off + 3:off + 5])[0]
                raw = data[off + 5:off + 5 + nlen]
                return clean_name(raw) if len(raw) == nlen else None
            off += elen
    except (IndexError, struct.error):
        pass
    return None


def learn(ip, name, keep=False):
    """Remember ip -> name. Returns True when that changed something.

    keep=True leaves a name that is already known alone (an SNI must not
    replace the name DNS gave).
    """
    old = NAMES.get(ip)
    if old == name or (keep and old):
        return False
    NAMES.pop(ip, None)
    NAMES[ip] = name
    while len(NAMES) > MAX_NAMES:
        NAMES.popitem(last=False)
    return True


def flush(acct, logpath, started):
    rec = {
        'ts': int(time.time()),
        'since': started,
        'hosts': [{'ip': ip, 'cls': cls, 'tx': v[0], 'rx': v[1]}
                  for (ip, cls), v in sorted(
                      acct.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))],
    }
    with open(logpath, 'a') as f:
        f.write(json.dumps(rec) + '\n')


def stats_files(datadir, cutoff):
    """Sorted (day, path) of the stats-*.jsonl files that may hold records at or after `cutoff`.

    Daily files are named stats-YYYY-MM-DD.jsonl; whole days before the
    cutoff's local date can be skipped without parsing them.
    """
    cutoff_day = time.strftime('%Y-%m-%d', time.localtime(cutoff))
    out = []
    try:
        names = sorted(os.listdir(datadir))
    except OSError:
        return out
    for name in names:
        if not name.startswith('stats-') or not name.endswith('.jsonl'):
            continue
        if name[6:16] < cutoff_day:
            continue
        out.append((name[6:16], os.path.join(datadir, name)))
    return out


def prune(datadir, keep_days):
    """Delete the daily logs older than keep_days. Returns how many were removed."""
    if keep_days <= 0:
        return 0
    limit = time.strftime('%Y-%m-%d', time.localtime(time.time() - keep_days * 86400))
    removed = 0
    try:
        names = os.listdir(datadir)
    except OSError:
        return 0
    for name in names:
        if name.startswith('stats-') and name.endswith('.jsonl') and name[6:16] < limit:
            try:
                os.remove(os.path.join(datadir, name))
                removed += 1
            except OSError:
                pass
    return removed


def bucket_for(hours):
    """Width in seconds of one chart bar: at most a few hundred bars per range."""
    if hours <= 2:
        return 60
    if hours <= 24:
        return 300
    if hours <= 24 * 7:
        return 3600
    return 4 * 3600


_ROLLUPS = {}  # (path, bucket) -> (size, rollup) for days that are over
_ROLLUP_LOCK = threading.Lock()


def file_rollup(path, bucket, cutoff, only=None):
    """Sum one daily log from `cutoff` on.

    Returns (hosts, series): hosts maps (ip, cls) to [tx, rx, last seen],
    series maps the start of a bucket to [tx, rx]. `only` is a set of
    addresses to count, None for all of them.
    """
    hosts = {}
    series = {}
    with open(path) as f:
        for line in f:
            try:
                rec = json.loads(line)
                ts = rec['ts']
                if ts < cutoff:
                    continue
                b = None
                for h in rec.get('hosts', ()):
                    if only is not None and h['ip'] not in only:
                        continue
                    if b is None:
                        b = series.setdefault(int(ts // bucket) * bucket, [0, 0])
                    a = hosts.setdefault((h['ip'], h['cls']), [0, 0, 0])
                    a[0] += h['tx']
                    a[1] += h['rx']
                    a[2] = max(a[2], ts)
                    b[0] += h['tx']
                    b[1] += h['rx']
            except (ValueError, KeyError, TypeError):
                continue
    return hosts, series


def aggregate(datadir, hours, bucket=None, only=None, now=None):
    """Sum the logs over the last `hours` hours.

    Returns (hosts, series) as file_rollup() does. A day that lies wholly inside
    the range and is over cannot change, so its sums are kept in memory.
    """
    now = time.time() if now is None else now
    bucket = bucket or bucket_for(hours)
    cutoff = now - hours * 3600
    cutoff_day = time.strftime('%Y-%m-%d', time.localtime(cutoff))
    today = time.strftime('%Y-%m-%d', time.localtime(now))
    hosts = {}
    series = {}
    for day, path in stats_files(datadir, cutoff):
        cacheable = only is None and cutoff_day < day < today
        got = None
        if cacheable:
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            with _ROLLUP_LOCK:
                hit = _ROLLUPS.get((path, bucket))
            if hit and hit[0] == size:
                got = hit[1]
        if got is None:
            try:
                got = file_rollup(path, bucket, cutoff, only)
            except (IOError, OSError):
                continue
            if cacheable:
                with _ROLLUP_LOCK:
                    if len(_ROLLUPS) > 200:
                        _ROLLUPS.clear()
                    _ROLLUPS[(path, bucket)] = (size, got)
        for k, v in got[0].items():
            a = hosts.setdefault(k, [0, 0, 0])
            a[0] += v[0]
            a[1] += v[1]
            a[2] = max(a[2], v[2])
        for t, v in got[1].items():
            b = series.setdefault(t, [0, 0])
            b[0] += v[0]
            b[1] += v[1]
    return hosts, series


def report(datadir, hours):
    hosts, _ = aggregate(datadir, hours)
    rows = sorted(hosts.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
    print('%-40s %-9s %12s %12s' % ('remote', 'class', 'tx_bytes', 'rx_bytes'))
    for (ip, cls), v in rows[:40]:
        print('%-40s %-9s %12d %12d' % (ip, cls, v[0], v[1]))


# Category rules, first match wins. `domains` match a host name or any name
# under it; `words` match anywhere in the name. Advertising and tracking come
# first so that e.g. an LG ad server counts as ads, not just as LG.
CATEGORIES = [
    ('ads', {
        'domains': (
            'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
            'googletagmanager.com', 'googletagservices.com', 'google-analytics.com',
            'app-measurement.com', 'crashlytics.com', 'scorecardresearch.com',
            'quantserve.com', 'moatads.com', 'adsrvr.org', 'adnxs.com',
            'amazon-adsystem.com', 'criteo.com', 'taboola.com', 'outbrain.com',
            'sentry.io', 'datadoghq.com', 'newrelic.com', 'nr-data.net',
            'branch.io', 'adjust.com', 'appsflyer.com', 'demdex.net', 'omtrdc.net',
            'lgsmartad.com', 'lgads.tv', 'alphonso.tv', 'samba.tv', 'innovid.com',
            'fwmrm.net', 'imrworldwide.com', 'conviva.com', 'smartclip.net',
            'device-metrics-us.amazon.com', 'unagi.amazon.com',
        ),
        'words': ('telemetry', 'analytics', 'metrics.', 'tracking', 'adserver',
                  'smartad', '.ads.', '.ad.', '.adservice.'),
    }),
    ('lg', {
        'domains': (
            'lge.com', 'lg.com', 'lgtvsdp.com', 'lgappstv.com', 'lgtvcommon.com',
            'lgtviot.com', 'lgecloud.com', 'lgthinq.com', 'lgeapi.com',
            'lgaccount.com', 'lgemembers.com', 'ueiwsp.com', 'lgchannels.com',
            'lgtvonline.lge.com', 'webostv.com', 'lgrecommends.com',
        ),
        'words': ('lgtv', 'lgapp'),
    }),
    ('media', {
        'domains': (
            'netflix.com', 'netflix.net', 'nflxvideo.net', 'nflximg.net',
            'nflxext.com', 'nflxso.net', 'youtube.com', 'youtu.be',
            'googlevideo.com', 'ytimg.com', 'ggpht.com', 'youtube-nocookie.com',
            'youtubei.googleapis.com', 'spotify.com', 'scdn.co', 'spotifycdn.com',
            'disneyplus.com', 'disney-plus.net', 'bamgrid.com', 'dssott.com',
            'tv.apple.com', 'itunes.apple.com', 'aaplimg.com', 'mzstatic.com',
            'twitch.tv', 'ttvnw.net', 'jtvnw.net', 'primevideo.com',
            'amazonvideo.com', 'aiv-cdn.net', 'aiv-delivery.net', 'pv-cdn.net',
            'media-amazon.com', 'hbomax.com', 'max.com', 'discomax.com',
            'hbo.com', 'player.pl', 'tvn.pl', 'tvp.pl', 'canalplus.com',
            'skyshowtime.com', 'plex.tv', 'plex.direct', 'jellyfin.org',
            'vimeo.com', 'vimeocdn.com', 'dazn.com', 'viaplay.com', 'rakuten.tv',
            'pluto.tv', 'crunchyroll.com',
        ),
        'words': ('jellyfin',),
    }),
    ('google', {
        'domains': (
            'google.com', 'googleapis.com', 'gstatic.com', '1e100.net',
            'googleusercontent.com', 'gvt1.com', 'gvt2.com', 'google.pl',
            'android.com', 'withgoogle.com',
        ),
        'words': (),
    }),
    ('infra', {
        'domains': (
            'cloudflare.com', 'cloudflare.net', 'cloudflare-dns.com', 'one.one.one.one',
            'cloudfront.net', 'amazonaws.com', 'awsglobalaccelerator.com',
            'aws-prd.net', 'a2z.com', 'akamai.net', 'akamaiedge.net',
            'akamaihd.net', 'akamaized.net', 'akadns.net', 'akahost.net',
            'edgekey.net', 'edgesuite.net', 'fastly.net', 'fastlylb.net',
            'edgecastcdn.net', 'llnwd.net', 'cdn77.org', 'azureedge.net',
            'azure.com', 'windows.net', 'trafficmanager.net', 'ntp.org',
            'dns.google', 'quad9.net', 'opendns.com', 'letsencrypt.org',
            'digicert.com', 'pki.goog', 'github.com', 'githubusercontent.com',
            'webosbrew.org',
        ),
        'words': ('cdn', '.ntp.', '.ocsp.', '.time.'),
    }),
]
CATEGORY_NAMES = [c for c, _ in CATEGORIES] + ['other']


def categorize(name):
    if not name:
        return 'other'
    n = name.lower().rstrip('.')
    dotted = '.' + n + '.'
    for cat, rule in CATEGORIES:
        for dom in rule['domains']:
            if n == dom or n.endswith('.' + dom):
                return cat
        for word in rule['words']:
            if word in dotted:
                return cat
    return 'other'


# Address ranges of networks that often show up without a name (the app had
# the address before the daemon started, or it never asked DNS). Only used
# for an address no name was seen for.
NETWORKS = [
    ('2a00:86c0:', 'Netflix', 'media'), ('2620:10c:7', 'Netflix', 'media'),
    ('45.57.', 'Netflix', 'media'), ('23.246.', 'Netflix', 'media'),
    ('2001:4860:', 'Google', 'google'), ('2a00:1450:', 'Google', 'google'),
    ('2606:4700:', 'Cloudflare', 'infra'), ('2a06:98c', 'Cloudflare', 'infra'),
    ('2600:9000:', 'Amazon CloudFront', 'infra'),
    ('2a02:26f0:', 'Akamai', 'infra'), ('2a04:4e42:', 'Fastly', 'infra'),
    ('2a05:d0', 'Amazon AWS', 'infra'), ('2600:1f', 'Amazon AWS', 'infra'),
]


def describe(ip):
    """(name, network, category) of a remote address."""
    name = NAMES.get(ip)
    if name:
        return name, None, categorize(name)
    for prefix, net, cat in NETWORKS:
        if ip.startswith(prefix):
            return None, net, cat
    return None, None, 'other'


def group_of(ip, cls):
    """What the page sorts a host under: internet hosts by category, the rest by class."""
    return describe(ip)[2] if cls == 'wan' else cls


def host_row(ip, cls, v):
    name, net, cat = describe(ip)
    return {'ip': ip, 'cls': cls, 'tx': v[0], 'rx': v[1], 'last': v[2],
            'name': name, 'net': net, 'cat': cat}


def series_rows(series):
    return [{'t': t, 'tx': v[0], 'rx': v[1]} for t, v in sorted(series.items())]


def parse_hours(qs):
    try:
        hours = float(qs.get('hours', 24))
    except ValueError:
        hours = 24
    return min(max(hours, 0.1), 24 * 90)


_CACHE = {}  # request key -> (expires, body)


def cached(key, ttl, build):
    now = time.time()
    hit = _CACHE.get(key)
    if hit and hit[0] > now:
        return hit[1]
    body = build()
    if len(_CACHE) > 50:
        _CACHE.clear()
    _CACHE[key] = (now + ttl, body)
    return body


def summary(datadir, hours):
    bucket = bucket_for(hours)
    hosts, series = aggregate(datadir, hours, bucket)
    rows = [host_row(ip, cls, v) for (ip, cls), v in sorted(
        hosts.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))]
    # where the bytes went: internet traffic by category, the rest by class
    groups = {}
    for r in rows:
        g = groups.setdefault(r['cat'] if r['cls'] == 'wan' else r['cls'],
                              {'tx': 0, 'rx': 0, 'hosts': 0})
        g['tx'] += r['tx']
        g['rx'] += r['rx']
        g['hosts'] += 1
    return {
        'hours': hours,
        'bucket': bucket,
        'generated': int(time.time()),
        'hosts': rows[:MAX_HOSTS],
        'host_count': len(rows),
        'groups': groups,
        'series': series_rows(series),
    }


def host_detail(datadir, ip, hours):
    bucket = bucket_for(hours)
    hosts, series = aggregate(datadir, hours, bucket, only=frozenset([ip]))
    tot = [0, 0, 0]
    for v in hosts.values():
        tot[0] += v[0]
        tot[1] += v[1]
        tot[2] = max(tot[2], v[2])
    name, net, cat = describe(ip)
    try:
        cls = classify(ip)
    except (ValueError, IndexError):
        cls = None
    return {
        'ip': ip, 'hours': hours, 'bucket': bucket,
        'generated': int(time.time()),
        'name': name, 'net': net, 'cat': cat, 'cls': cls,
        'totals': {'tx': tot[0], 'rx': tot[1]}, 'last': tot[2],
        'series': series_rows(series),
    }


def kind_detail(datadir, kind, hours):
    """The traffic over time of every host of one kind (see group_of)."""
    bucket = bucket_for(hours)
    hosts, _ = aggregate(datadir, hours, bucket)
    only = frozenset(ip for ip, cls in hosts if group_of(ip, cls) == kind)
    series = aggregate(datadir, hours, bucket, only=only)[1] if only else {}
    return {'kind': kind, 'hours': hours, 'bucket': bucket,
            'generated': int(time.time()), 'hosts': len(only),
            'series': series_rows(series)}


def status(datadir):
    days = 0
    size = 0
    first = None
    try:
        for name in sorted(os.listdir(datadir)):
            if name.startswith('stats-') and name.endswith('.jsonl'):
                days += 1
                first = first or name[6:16]
                size += os.path.getsize(os.path.join(datadir, name))
    except OSError:
        pass
    return {
        'version': VERSION,
        'started': int(STARTED),
        'now': int(time.time()),
        'iface': INFO['iface'],
        'names': len(NAMES),
        'days': days,
        'first_day': first,
        'data_bytes': size,
    }


def live():
    hosts = []
    for h in LIVE['hosts']:
        name, net, cat = describe(h['ip'])
        hosts.append(dict(h, name=name, net=net, cat=cat))
    return {'since': LIVE['since'], 'now': time.time(), 'rate': dict(RATE),
            'hosts': hosts}


def api_response(path, datadir):
    """Return (status, body-dict) for a GET path like /api/summary?hours=1."""
    parts = path.split('?', 1)
    qs = {}
    if len(parts) == 2:
        for kv in parts[1].split('&'):
            if '=' in kv:
                k, v = kv.split('=', 1)
                qs[k] = v.replace('%3A', ':').replace('%3a', ':')
    if parts[0] == '/api/summary':
        hours = parse_hours(qs)
        ttl = 15 if hours <= 2 else 60 if hours <= 24 else 600
        body = dict(cached(('summary', hours), ttl, lambda: summary(datadir, hours)))
        body['rate'] = dict(RATE)
        body['version'] = VERSION
        return 200, body
    if parts[0] == '/api/host':
        hours = parse_hours(qs)
        ip = qs.get('ip', '')
        ttl = 15 if hours <= 2 else 60 if hours <= 24 else 600
        return 200, cached(('host', ip, hours), ttl,
                           lambda: host_detail(datadir, ip, hours))
    if parts[0] == '/api/kind':
        hours = parse_hours(qs)
        kind = qs.get('kind', '')
        ttl = 15 if hours <= 2 else 60 if hours <= 24 else 600
        return 200, cached(('kind', kind, hours), ttl,
                           lambda: kind_detail(datadir, kind, hours))
    if parts[0] == '/api/live':
        return 200, live()
    if parts[0] == '/api/status':
        return 200, status(datadir)
    return 404, {'error': 'not found'}


def page_path():
    """The app's page: in the installed app, or in the source tree."""
    service = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app_id = os.path.basename(service)
    if app_id.endswith('.service'):
        app_id = app_id[:-len('.service')]
    for path in (
            os.path.join(os.path.dirname(os.path.dirname(service)), 'applications', app_id, 'index.html'),
            os.path.join(os.path.dirname(service), 'app', 'index.html')):
        if os.path.isfile(path):
            return path
    return None


def http_response(req, datadir):
    """Answer one raw HTTP request. Returns the bytes to send."""
    path = req.split(' ')[1] if req.startswith('GET ') and req.count(' ') >= 2 else None
    ctype = 'application/json'
    if path is not None and path.split('?', 1)[0] in ('/', '/index.html'):
        try:
            with open(page_path() or '', 'rb') as f:
                body = f.read()
            code, ctype = 200, 'text/html; charset=utf-8'
        except (IOError, OSError):
            code, body = 404, b'{"error": "page not installed"}'
    elif path is None:
        code, body = 400, b'{"error": "bad request"}'
    else:
        code, obj = api_response(path, datadir)
        body = json.dumps(obj).encode()
    reason = {200: 'OK', 400: 'Bad Request', 404: 'Not Found'}.get(code, 'ERR')
    head = ('HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n'
            'Cache-Control: no-store\r\n\r\n'
            % (code, reason, ctype, len(body)))
    return head.encode() + body


def serve_http(where, datadir):
    """Minimal HTTP/1.0 server (the stdlib httpd modules are absent on webOS).

    `where` is a TCP port (every interface) or the path of a Unix socket, which
    only the owner can open. Runs on a daemon thread; each request is answered
    on its own thread so a slow client cannot block the accept loop.
    """
    if isinstance(where, int):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for attempt in range(10):
            try:
                srv.bind(('', where))
                break
            except socket.error:  # the daemon this one replaces is still going down
                if attempt == 9:
                    raise
                time.sleep(1)
    else:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            os.remove(where)  # left by a daemon that was killed
        except OSError:
            pass
        mask = os.umask(0o177)  # the socket is made as rw for the owner only
        try:
            srv.bind(where)
        finally:
            os.umask(mask)
        INFO['socket'] = (where, os.stat(where).st_ino)
    srv.listen(8)
    keep(srv)

    def handle(conn):
        try:
            conn.settimeout(10)
            req = conn.recv(8192).decode('latin-1')
            conn.sendall(http_response(req, datadir))
        except Exception:
            import traceback
            traceback.print_exc()
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def loop():
        while RUNNING:
            try:
                conn, _ = srv.accept()
            except Exception:
                continue
            t = threading.Thread(target=handle, args=(conn,))
            t.daemon = True
            t.start()

    t = threading.Thread(target=loop)
    t.daemon = True
    t.start()


def load_names(datadir):
    try:
        with open(os.path.join(datadir, 'names.json')) as f:
            for ip, name in json.load(f).items():
                NAMES[ip] = name
    except Exception:
        pass


def save_names(datadir):
    path = os.path.join(datadir, 'names.json')
    with open(path + '.tmp', 'w') as f:
        json.dump(NAMES, f)
    os.rename(path + '.tmp', path)


def observe(frame, local, acct, classes=None, lan6=()):
    """Count one frame. Returns (bytes sent, bytes received, a name was learned).

    `classes` remembers the class of each address between calls.
    """
    p = parse(frame, local)
    if not p:
        return 0, 0, False
    ip, n = p['remote'], p['n']
    cls = classes.get(ip) if classes is not None else None
    if cls is None:
        cls = classify(ip, lan6)
        if classes is not None:
            classes[ip] = cls
    key = (ip, cls)
    v = acct.get(key)
    if v is None:
        v = acct[key] = [0, 0]
    tx = p['dir'] == 'tx'
    v[0 if tx else 1] += n
    learned = False
    if p['proto'] == 17 and p['sport'] == 53:
        for addr, name in sniff_dns(frame[p['l4'] + 8:]).items():
            learned = learn(addr, name) or learned
    elif p['proto'] == 6 and tx and p['dport'] == 443 and len(frame) > p['l4'] + 13:
        payload = frame[p['l4'] + (frame[p['l4'] + 12] >> 4) * 4:]
        if len(payload) > 5 and payload[0] == 0x16:
            name = sniff_sni(payload)
            if name:
                learned = learn(ip, name, keep=True)
    return (n, 0, learned) if tx else (0, n, learned)


def remove_socket():
    """Remove the Unix socket, unless a newer daemon has put its own there."""
    if INFO['socket']:
        where, inode = INFO['socket']
        INFO['socket'] = None
        try:
            if os.stat(where).st_ino == inode:
                os.remove(where)
        except OSError:
            pass


def clean_up_after_removal():
    """The app was removed: take away what its files left behind on the TV.

    webOS runs nothing of a package when it is removed, so the daemon, which
    outlives its files, does it: the boot link that now points nowhere and the
    socket. The collected data stays.
    """
    try:
        if os.path.islink(HOOK) and not os.path.exists(HOOK):
            os.remove(HOOK)
    except OSError:
        pass
    remove_socket()


def option(args, flag, default, cast=str):
    return cast(args[args.index(flag) + 1]) if flag in args else default


def main():
    args = sys.argv[1:]
    datadir = option(args, '-d', '/var/lib/trafficmon')
    if '--version' in args:
        print(VERSION)
        return
    if '--report' in args:
        report(datadir, option(args, '--hours', 24, float))
        return
    # Started by the Luna service, the daemon inherits that process's open files
    # (its bus connection among them); they are not the daemon's to hold.
    os.closerange(3, 256)
    try:
        # up to 10, not by 10: the daemon keeps its priority when it starts itself again
        os.nice(max(0, 10 - os.nice(0)))
    except OSError:
        pass
    iface = option(args, '-i', 'auto')
    auto = iface == 'auto'
    if auto:
        iface = default_iface() or 'wlan0'
    INFO['iface'] = iface
    flush_s = option(args, '-f', 60, int)
    keep_days = option(args, '--keep-days', 90, int)
    if not os.path.isdir(datadir):
        os.makedirs(datadir)
    sockpath = option(args, '--socket', None)
    if sockpath:
        serve_http(sockpath, datadir)
    if '--http' in args:
        serve_http(option(args, '--http', 8899, int), datadir)
    load_names(datadir)
    local = local_ips(iface)
    lan6 = lan_prefixes(local)
    classes = {}
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    s.settimeout(5)
    keep(s)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)

    acct = {}
    names_dirty = False
    day = time.strftime('%Y-%m-%d')
    logpath = os.path.join(datadir, 'stats-%s.jsonl' % day)
    last_flush = started = time.time()
    rate_ts = started
    script = os.path.abspath(__file__)
    script_mtime = os.path.getmtime(script)
    script_gone = 0
    restart = False
    rate_tx = rate_rx = 0
    prune(datadir, keep_days)

    while RUNNING:
        try:
            frame = bytearray(s.recv(65535))
        except (socket.timeout, socket.error):
            frame = None
        if frame:
            tx, rx, learned = observe(frame, local, acct, classes, lan6)
            rate_tx += tx
            rate_rx += rx
            names_dirty = names_dirty or learned
        now = time.time()
        if now - rate_ts >= 5:
            RATE['tx'] = int(rate_tx / (now - rate_ts))
            RATE['rx'] = int(rate_rx / (now - rate_ts))
            rate_tx = rate_rx = 0
            rate_ts = now
            LIVE['since'] = started
            LIVE['hosts'] = [{'ip': ip, 'cls': cls, 'tx': v[0], 'rx': v[1]}
                             for (ip, cls), v in acct.items()]
        if now - last_flush >= flush_s:
            try:
                if acct:
                    flush(acct, logpath, started)
                if names_dirty:
                    save_names(datadir)
                    names_dirty = False
            except Exception:
                pass
            acct = {}
            started = last_flush = now
            # the addresses change (DHCP, IPv6 privacy addresses); keep the old
            # set if the interface is down for a moment
            local = local_ips(iface) or local
            lan6 = lan_prefixes(local)
            classes = {}
            today = time.strftime('%Y-%m-%d')
            if today != day:
                day = today
                logpath = os.path.join(datadir, 'stats-%s.jsonl' % day)
                prune(datadir, keep_days)
            # the TV moved between Wi-Fi and the cable
            if auto and default_iface() not in (None, iface):
                restart = True
                break
            # An update of the app replaces this file: start again as the new
            # version. The file stays away (an update puts it back within a
            # minute): the app was removed, so clean up and stop.
            try:
                if os.path.getmtime(script) != script_mtime:
                    restart = True
                    break
                script_gone = 0
            except OSError:
                script_gone += 1
                if script_gone >= 3:
                    clean_up_after_removal()
                    break
    try:
        if acct:
            flush(acct, logpath, started)
        if names_dirty:
            save_names(datadir)
    except Exception:
        pass
    if not restart:
        remove_socket()
    if restart:
        for sock in SOCKETS:
            try:
                sock.close()
            except Exception:
                pass
        os.execv(sys.executable, [sys.executable, script] + sys.argv[1:])


if __name__ == '__main__':
    main()
