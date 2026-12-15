#!/usr/bin/env python3
"""Serve the app with made-up traffic, for screenshots and for work on the page.

    python3 tools/demo.py [port]     then open http://127.0.0.1:8899/

Nothing here is captured anywhere: the addresses are documentation ranges
(apart from one in a Netflix range, to show a host without a name).
"""
import json
import os
import random
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # no __pycache__ in the folder that gets packaged
sys.path.insert(0, os.path.join(HERE, '..', 'service', 'daemon'))
import trafficmon as tm  # noqa: E402

# name, address, bytes sent and received per active minute, share of minutes it is active
EVENING = [  # while someone watches
    ('ipv6-c012-waw001-ix.1.oca.nflxvideo.net', '2001:db8:86c0::12', 9e4, 4.2e7, 0.9),
    ('www.netflix.com', '2001:db8:86c0::1', 4e3, 3e4, 0.3),
    ('rr3---sn-f5f7lnl6.googlevideo.com', '2001:db8:4860::7', 5e4, 1.6e7, 0.35),
    ('www.youtube.com', '2001:db8:4860::2', 6e3, 9e4, 0.3),
    ('i.ytimg.com', '2001:db8:4860::9', 2e3, 2.5e5, 0.2),
    (None, '2a00:86c0:2022:2022::176', 3e4, 9e6, 0.15),
    ('pagead2.googlesyndication.com', '203.0.113.40', 9e3, 2e4, 0.25),
    ('ad.lgsmartad.com', '203.0.113.77', 2.2e4, 6e3, 0.2),
]
ALWAYS = [  # day and night, as long as the TV is on
    ('eic.cdpsvc.lgtvcommon.com', '198.51.100.21', 2.4e3, 3.1e3, 0.5),
    ('snu.lge.com', '198.51.100.30', 900, 1.4e3, 0.08),
    ('www.ueiwsp.com', '198.51.100.44', 1.8e3, 900, 0.2),
    ('www.google-analytics.com', '203.0.113.12', 1.5e3, 700, 0.15),
    ('www.gstatic.com', '2001:db8:4860::40', 700, 5e3, 0.1),
    ('time.cloudflare.com', '2001:db8:4700::123', 90, 90, 0.2),
    ('d1b402l3mw86j5.cloudfront.net', '2001:db8:9000::a1', 1.2e3, 4e4, 0.12),
    ('repo.webosbrew.org', '2001:db8:98c1::b', 600, 1.5e4, 0.03),
    ('api.example.org', '203.0.113.200', 800, 2.5e3, 0.1),
    (None, '192.168.1.1', 300, 420, 0.9),
    (None, '192.168.1.108', 500, 2.6e3, 0.4),
    (None, '224.0.0.251', 240, 0, 0.8),
    (None, 'ff02::fb', 235, 0, 0.8),
]


def make(datadir, days=30, now=None):
    rnd = random.Random(7)
    now = int(now or time.time())
    for name, ip, _tx, _rx, _p in EVENING + ALWAYS:
        if name:
            tm.learn(ip, name)
    files = {}
    for ts in range(now - days * 86400, now + 1, 60):
        lt = time.localtime(ts)
        hour = lt.tm_hour + lt.tm_min / 60.0
        if not 7 <= hour < 23.5:        # the TV is off at night
            continue
        hosts = ALWAYS + (EVENING if 19.5 <= hour < 23 and rnd.random() < 0.97 else [])
        rows = []
        for _name, ip, tx, rx, p in hosts:
            if rnd.random() < p:
                rows.append({'ip': ip, 'cls': tm.classify(ip),
                             'tx': int(tx * rnd.uniform(0.4, 1.6)), 'rx': int(rx * rnd.uniform(0.4, 1.6))})
        if rows:
            day = time.strftime('%Y-%m-%d', lt)
            files.setdefault(day, []).append(json.dumps({'ts': ts, 'since': ts - 60, 'hosts': rows}))
    for day, lines in files.items():
        with open(os.path.join(datadir, 'stats-%s.jsonl' % day), 'w') as f:
            f.write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    datadir = tempfile.mkdtemp(prefix='trafficmon-demo-')
    make(datadir)
    tm.RATE.update(tx=48200, rx=5310000)
    tm.serve_http(port, datadir)
    print('http://127.0.0.1:%d/   (data in %s, Ctrl-C to stop)' % (port, datadir))
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        pass
