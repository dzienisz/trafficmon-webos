#!/usr/bin/env python
# trafficmon.py - per-remote-host byte counter for rooted webOS TV (Python 2.7).
# Counts IPv4/IPv6 bytes in/out per remote IP on one interface, classifies each
# remote as lan/private/multicast/wan, and appends JSON lines to a daily log.
# Usage: trafficmon.py [-i wlan0] [-d /var/lib/trafficmon] [-f 60]
#        trafficmon.py --report [-d /var/lib/trafficmon] [--hours 24]
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

ETH_P_ALL = 0x0003
RUNNING = True
LIVE = {'since': 0, 'hosts': []}
NAMES = {}  # ip -> hostname, learned passively from DNS answers


def _stop(signum, frame):
    global RUNNING
    RUNNING = False


def local_ips(iface):
    ips = set()
    try:
        import fcntl
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ips.add(socket.inet_ntoa(fcntl.ioctl(
            s.fileno(), 0x8915,  # SIOCGIFADDR
            struct.pack('256s', iface[:15])))[20:24])
    except Exception:
        pass
    try:
        with open('/proc/net/if_inet6') as f:
            for line in f:
                parts = line.split()
                if len(parts) == 6 and parts[5] == iface:
                    raw = parts[0]
                    ip = socket.inet_ntop(socket.AF_INET6,
                                          raw.decode('hex'))
                    ips.add(ip)
    except Exception:
        pass
    return ips


def classify(ip):
    if ':' in ip:
        if ip.startswith('ff'):
            return 'multicast'
        if ip.startswith('fe80') or ip.startswith('fc') or ip.startswith('fd'):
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
    """Return dict(remote, direction, n, proto, sport, dport, l4off) or None."""
    if len(frame) < 14:
        return None
    eth = struct.unpack('!H', frame[12:14])[0]
    off = 14
    if eth in (0x8100, 0x88a8):  # VLAN tags
        eth = struct.unpack('!H', frame[16:18])[0]
        off = 18
    if eth == 0x0800 and len(frame) >= off + 20:
        ihl = (ord(frame[off]) & 0x0f) * 4
        n = struct.unpack('!H', frame[off + 2:off + 4])[0]
        proto = ord(frame[off + 9])
        src = socket.inet_ntoa(frame[off + 12:off + 16])
        dst = socket.inet_ntoa(frame[off + 16:off + 20])
        l4 = off + ihl
    elif eth == 0x86dd and len(frame) >= off + 40:
        n = struct.unpack('!H', frame[off + 4:off + 6])[0] + 40
        proto = ord(frame[off + 6])
        src = socket.inet_ntop(socket.AF_INET6, frame[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, frame[off + 24:off + 40])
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


def dns_name(msg, off):
    """Decode a (possibly compressed) DNS name at msg[off:]."""
    labels = []
    seen = 0
    while True:
        if off >= len(msg) or seen > 20:
            return None
        ln = ord(msg[off])
        if ln == 0:
            return '.'.join(labels)
        if ln & 0xc0 == 0xc0:
            if off + 1 >= len(msg):
                return None
            off = ((ln & 0x3f) << 8) | ord(msg[off + 1])
            seen += 1
            continue
        off += 1
        if off + ln > len(msg):
            return None
        labels.append(msg[off:off + ln].decode('latin-1'))
        off += ln


def dns_skip_name(msg, off):
    while True:
        ln = ord(msg[off])
        if ln == 0:
            return off + 1
        if ln & 0xc0 == 0xc0:
            return off + 2
        off += 1 + ln


def sniff_dns(msg):
    """Map answer IPs -> owner name from a DNS message (A/AAAA only)."""
    out = {}
    if len(msg) < 12:
        return out
    try:
        qd, an = struct.unpack('!HH', msg[4:8])[0:2]
        off = 12
        for _ in range(qd):
            off = dns_skip_name(msg, off) + 4
        for _ in range(an):
            name = dns_name(msg, off)
            off = dns_skip_name(msg, off)
            if off + 10 > len(msg):
                break
            rtype = struct.unpack('!H', msg[off:off + 2])[0]
            rdlen = struct.unpack('!H', msg[off + 8:off + 10])[0]
            rdata = msg[off + 10:off + 10 + rdlen]
            off += 10 + rdlen
            if not name:
                continue
            if rtype == 1 and rdlen == 4:
                out.setdefault(socket.inet_ntoa(rdata), name)
            elif rtype == 28 and rdlen == 16:
                out.setdefault(socket.inet_ntop(socket.AF_INET6, rdata), name)
    except (IndexError, struct.error, ValueError):
        pass
    return out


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
    """Sorted stats-*.jsonl paths that may hold records at/after `cutoff`.

    Daily files are named stats-YYYY-MM-DD.jsonl; whole days before the
    cutoff's local date can be skipped without parsing them.
    """
    cutoff_day = time.strftime('%Y-%m-%d', time.localtime(cutoff))
    for name in sorted(os.listdir(datadir)):
        if not name.startswith('stats-') or not name.endswith('.jsonl'):
            continue
        if name[6:16] < cutoff_day:
            continue
        yield os.path.join(datadir, name)


def aggregate(datadir, hours):
    """Sum JSONL deltas over the last `hours` hours.

    Returns {'hosts': {key: [tx, rx]}, 'series': {minute_ts: [tx, rx]}}.
    """
    cutoff = time.time() - hours * 3600
    agg = {}
    series = {}
    for path in stats_files(datadir, cutoff):
        with open(path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get('ts', 0) < cutoff:
                    continue
                bucket = int(rec['ts'] // 60) * 60
                b = series.setdefault(bucket, [0, 0])
                for h in rec.get('hosts', []):
                    k = (h['ip'], h['cls'])
                    a = agg.setdefault(k, [0, 0])
                    a[0] += h['tx']
                    a[1] += h['rx']
                    b[0] += h['tx']
                    b[1] += h['rx']
    return agg, series


def report(datadir, hours):
    agg, _ = aggregate(datadir, hours)
    rows = sorted(agg.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
    print('%-40s %-9s %12s %12s' % ('remote', 'class', 'tx_bytes', 'rx_bytes'))
    for (ip, cls), (tx, rx) in rows[:40]:
        print('%-40s %-9s %12d %12d' % (ip, cls, tx, rx))


CATEGORIES = [
    ('telemetry', ('analytics.', 'telemetry.', 'metrics.', 'tracking.',
                   'crashlytics.', 'sentry.', 'datadog', 'ad.',
                   'ads.', 'adsystem.', 'doubleclick.', 'moatads.',
                   'scorecardresearch.', 'quantserve.')),
    ('lg', ('ueiwsp.', 'lge.com', 'lgtvsdp.', 'lgappstv.', 'lgwebsos.', 'lgecares.',
            'itv.lg', 'snu.lge.', 'aic.lg.', 'ngfts.lge.', 'gts.lge.',
            'ad.lgappstv.', 'info.lgsmartad.', 'lgsmartad.')),
    ('media', ('netflix.', 'nflx', 'youtube.', 'googlevideo.', 'ytimg.',
               'spotify.', 'scdn.co', 'disneyplus.', 'bamgrid.', 'dssott.',
               'apple.com', 'itunes.', 'tv.apple', 'twitch.', 'ttvnw.',
               'primevideo.', 'amazonvideo.', 'hbomax.', 'max.com',
               'jellyfin', 'twitchtv.')),
    ('infra', ('cloudflare.', 'akamai', 'fastly.', 'amazonaws.',
               'cloudfront.', 'edgecast', 'llnwd.', 'cdn',
               'pool.ntp.', 'time.', 'dns.google', 'cloudflare-dns.')),
    ('google', ('google.com', 'googleapis.', 'gstatic.', '1e100.',
                'google-analytics.', 'googletag', 'doubleclick.')),
]


def categorize(name):
    if not name:
        return 'other'
    n = name.lower()
    # order matters: telemetry-like names win over their owner domain
    for cat, suffixes in CATEGORIES:
        for suf in suffixes:
            if n == suf.rstrip('.') or n.endswith(suf):
                return cat
    return 'other'


def api_response(path, datadir):
    """Return (status, body-dict) for a GET path like /api/summary?hours=1."""
    parts = path.split('?', 1)
    qs = {}
    if len(parts) == 2:
        for kv in parts[1].split('&'):
            if '=' in kv:
                k, v = kv.split('=', 1)
                qs[k] = v
    if parts[0] == '/api/summary':
        try:
            hours = float(qs.get('hours', 24))
        except ValueError:
            hours = 24
        agg, series = aggregate(datadir, hours)
        hosts = [{'ip': ip, 'cls': cls, 'tx': v[0], 'rx': v[1],
                  'name': NAMES.get(ip), 'cat': categorize(NAMES.get(ip))}
                 for (ip, cls), v in sorted(
                     agg.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))]
        live_hosts = [dict(h, name=NAMES.get(h['ip']),
                           cat=categorize(NAMES.get(h['ip'])))
                      for h in LIVE['hosts']]
        return 200, {
            'hours': hours,
            'generated': int(time.time()),
            'hosts': hosts,
            'live': {'since': LIVE['since'], 'hosts': live_hosts},
            'series': [{'t': t, 'tx': v[0], 'rx': v[1]}
                       for t, v in sorted(series.items())],
        }
    if parts[0] == '/api/host':
        ip = qs.get('ip', '')
        try:
            hours = float(qs.get('hours', 24))
        except ValueError:
            hours = 24
        cutoff = time.time() - hours * 3600
        series = {}
        tot = [0, 0]
        for path in stats_files(datadir, cutoff):
            with open(path) as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if rec.get('ts', 0) < cutoff:
                        continue
                    bucket = int(rec['ts'] // 60) * 60
                    for h in rec.get('hosts', []):
                        if h['ip'] != ip:
                            continue
                        b = series.setdefault(bucket, [0, 0])
                        b[0] += h['tx']
                        b[1] += h['rx']
                        tot[0] += h['tx']
                        tot[1] += h['rx']
        return 200, {
            'ip': ip, 'hours': hours, 'name': NAMES.get(ip),
            'cat': categorize(NAMES.get(ip)),
            'totals': {'tx': tot[0], 'rx': tot[1]},
            'series': [{'t': t, 'tx': v[0], 'rx': v[1]}
                       for t, v in sorted(series.items())],
        }
    if parts[0] == '/api/live':
        return 200, dict(LIVE)
    return 404, {'error': 'not found'}


def serve_http(port, datadir):
    """Minimal HTTP/1.0 JSON server (stdlib httpd modules are absent on webOS).

    Runs on a daemon thread; each request is answered on its own thread so a
    slow client cannot block the accept loop.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('', port))
    srv.listen(8)

    def handle(conn):
        try:
            conn.settimeout(10)
            req = conn.recv(8192).decode('latin-1')
            path = req.split(' ')[1] if req.startswith('GET ') else '/'
            code, obj = api_response(path, datadir)
            body = json.dumps(obj).encode()
            reason = {200: 'OK', 404: 'Not Found'}.get(code, 'ERR')
            conn.sendall(
                ('HTTP/1.0 %d %s\r\nContent-Type: application/json\r\n'
                 'Content-Length: %d\r\nAccess-Control-Allow-Origin: *\r\n'
                 '\r\n' % (code, reason, len(body))).encode() + body)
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


def main():
    try:
        os.nice(10)
    except OSError:
        pass
    iface = 'wlan0'
    datadir = '/var/lib/trafficmon'
    flush_s = 60
    args = sys.argv[1:]
    if '--report' in args:
        hours = 24
        if '--hours' in args:
            hours = float(args[args.index('--hours') + 1])
        if '-d' in args:
            datadir = args[args.index('-d') + 1]
        report(datadir, hours)
        return
    if '-i' in args:
        iface = args[args.index('-i') + 1]
    if '-d' in args:
        datadir = args[args.index('-d') + 1]
    if '-f' in args:
        flush_s = int(args[args.index('-f') + 1])
    if '--http' in args:
        port = int(args[args.index('--http') + 1])
        serve_http(port, datadir)

    if not os.path.isdir(datadir):
        os.makedirs(datadir)
    try:
        with open(os.path.join(datadir, 'names.json')) as f:
            NAMES.update(json.load(f))
    except Exception:
        pass
    local = local_ips(iface)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                      socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    s.settimeout(5)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    acct = {}
    names_dirty = False
    day = time.strftime('%Y-%m-%d')
    logpath = os.path.join(datadir, 'stats-%s.jsonl' % day)
    last_flush = started = time.time()
    live_ts = 0

    while RUNNING:
        try:
            frame = s.recv(65535)
        except socket.timeout:
            frame = None
        except socket.error:
            frame = None
        if frame:
            p = parse(frame, local)
            if p:
                ip, direction, n = p['remote'], p['dir'], p['n']
                key = (ip, classify(ip))
                v = acct.get(key)
                if v is None:
                    acct[key] = [n, 0] if direction == 'tx' else [0, n]
                elif direction == 'tx':
                    v[0] += n
                else:
                    v[1] += n
                if p['proto'] == 17 and 53 in (p['sport'], p['dport']):
                    fresh = sniff_dns(frame[p['l4'] + 8:])
                    if any(NAMES.get(k) != v for k, v in fresh.items()):
                        NAMES.update(fresh)
                        names_dirty = True
        now = time.time()
        today = time.strftime('%Y-%m-%d')
        if today != day:
            day = today
            logpath = os.path.join(datadir, 'stats-%s.jsonl' % day)
            acct = {}
            started = now
        if now - last_flush >= flush_s:
            try:
                flush(acct, logpath, started)
                if names_dirty:
                    names_path = os.path.join(datadir, 'names.json')
                    with open(names_path + '.tmp', 'w') as nf:
                        json.dump(NAMES, nf)
                    os.rename(names_path + '.tmp', names_path)
                    names_dirty = False
            except Exception:
                pass
            acct = {}
            started = now
            last_flush = now
        if now - live_ts >= 5:
            LIVE['since'] = started
            LIVE['hosts'] = [{'ip': ip, 'cls': cls, 'tx': v[0], 'rx': v[1]}
                             for (ip, cls), v in acct.items()]
            live_ts = now
    try:
        flush(acct, logpath, started)
    except Exception:
        pass


if __name__ == '__main__':
    main()
