"""Tests for the daemon. Run: python3 -m unittest discover tests"""
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True  # no __pycache__ in the folder that gets packaged
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'service', 'daemon'))
import trafficmon as tm  # noqa: E402

TV4 = '192.168.0.161'
TV6 = '2a02:a31a::10'


def eth(payload, ethertype):
    return b'\x00' * 12 + struct.pack('!H', ethertype) + payload


def ipv4(src, dst, proto, payload):
    return eth(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                           socket.inet_aton(src), socket.inet_aton(dst)) + payload, 0x0800)


def ipv6(src, dst, proto, payload):
    return eth(struct.pack('!IHBB16s16s', 0x60000000, len(payload), proto, 64,
                           socket.inet_pton(socket.AF_INET6, src),
                           socket.inet_pton(socket.AF_INET6, dst)) + payload, 0x86dd)


def udp(sport, dport, payload):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload):
    return struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 5 << 4, 0x18, 0, 0, 0) + payload


def qname(name):
    return b''.join(struct.pack('B', len(l)) + l.encode() for l in name.split('.')) + b'\x00'


def dns_response(asked, answers):
    """answers: [(owner, type, rdata bytes)]; owners are written out in full."""
    msg = struct.pack('!HHHHHH', 1, 0x8180, 1, len(answers), 0, 0)
    msg += qname(asked) + struct.pack('!HH', 1, 1)
    for owner, rtype, rdata in answers:
        msg += qname(owner) + struct.pack('!HHIH', rtype, 1, 60, len(rdata)) + rdata
    return msg


def client_hello(server_name):
    name = server_name.encode()
    sni = struct.pack('!HBH', len(name) + 3, 0, len(name)) + name
    exts = struct.pack('!HH', 0x000a, 2) + b'\x00\x00'          # some other extension first
    exts += struct.pack('!HH', 0, len(sni)) + sni
    body = b'\x03\x03' + b'\x11' * 32 + b'\x00' + struct.pack('!H', 2) + b'\x13\x01' + b'\x01\x00'
    body += struct.pack('!H', len(exts)) + exts
    hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


class Parse(unittest.TestCase):
    def test_ipv4_directions(self):
        f = bytearray(ipv4(TV4, '8.8.8.8', 17, udp(4000, 53, b'x' * 10)))
        p = tm.parse(f, {TV4})
        self.assertEqual((p['remote'], p['dir'], p['n'], p['dport']), ('8.8.8.8', 'tx', 38, 53))
        f = bytearray(ipv4('8.8.8.8', TV4, 17, udp(53, 4000, b'')))
        self.assertEqual(tm.parse(f, {TV4})['dir'], 'rx')

    def test_ipv6_counts_header(self):
        f = bytearray(ipv6(TV6, '2606:4700::1', 6, tcp(5000, 443, b'abc')))
        p = tm.parse(f, {TV6})
        self.assertEqual((p['remote'], p['n'], p['dport']), ('2606:4700::1', 40 + 20 + 3, 443))

    def test_not_ours_or_short(self):
        self.assertIsNone(tm.parse(bytearray(ipv4('1.1.1.1', '2.2.2.2', 6, tcp(1, 2, b''))), {TV4}))
        self.assertIsNone(tm.parse(bytearray(b'\x00' * 10), {TV4}))
        self.assertIsNone(tm.parse(bytearray(eth(b'\x00' * 30, 0x0806)), {TV4}))

    def test_home_devices_with_public_ipv6_are_lan(self):
        lan6 = tm.lan_prefixes({TV6, 'fe80::1', TV4})
        self.assertEqual(tm.classify('2a02:a31a::99', lan6), 'lan')
        self.assertEqual(tm.classify('2a02:a31a:0:1::99', lan6), 'wan')
        acct, classes = {}, {}
        tm.observe(bytearray(ipv6(TV6, '2a02:a31a::99', 6, tcp(1, 2, b''))), {TV6}, acct, classes, lan6)
        self.assertEqual(list(acct), [('2a02:a31a::99', 'lan')])
        self.assertEqual(classes, {'2a02:a31a::99': 'lan'})

    def test_classify(self):
        for ip, cls in [('192.168.0.1', 'lan'), ('10.1.2.3', 'lan'), ('172.20.0.1', 'lan'),
                        ('172.32.0.1', 'wan'), ('224.0.0.251', 'multicast'), ('8.8.8.8', 'wan'),
                        ('fe80::1', 'lan'), ('ff02::fb', 'multicast'), ('2606:4700::1', 'wan')]:
            self.assertEqual(tm.classify(ip), cls, ip)


class Names(unittest.TestCase):
    def setUp(self):
        tm.NAMES.clear()

    def test_dns_uses_the_name_asked_for(self):
        msg = dns_response('api.lgtvsdp.com', [
            ('api.lgtvsdp.com', 5, qname('d123.cloudfront.net')),
            ('d123.cloudfront.net', 1, socket.inet_aton('13.32.1.2')),
            ('d123.cloudfront.net', 28, socket.inet_pton(socket.AF_INET6, '2600:9000::1')),
        ])
        self.assertEqual(tm.sniff_dns(bytearray(msg)),
                         {'13.32.1.2': 'api.lgtvsdp.com', '2600:9000::1': 'api.lgtvsdp.com'})

    def test_dns_compressed_owner_and_query_ignored(self):
        msg = struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + qname('Example.COM') + struct.pack('!HH', 1, 1)
        msg += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('93.184.216.34')
        self.assertEqual(tm.sniff_dns(bytearray(msg)), {'93.184.216.34': 'example.com'})
        query = struct.pack('!HHHHHH', 1, 0x0100, 1, 0, 0, 0) + qname('example.com') + struct.pack('!HH', 1, 1)
        self.assertEqual(tm.sniff_dns(bytearray(query)), {})

    def test_dns_garbage_is_harmless(self):
        msg = dns_response('a.example.com', [('a.example.com', 1, socket.inet_aton('1.2.3.4'))])
        for cut in range(len(msg)):
            tm.sniff_dns(bytearray(msg[:cut]))
        loop = struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + b'\xc0\x0c' + b'\x00' * 20
        self.assertEqual(tm.sniff_dns(bytearray(loop)), {})
        bad = dns_response('bad name<script>.com', [('x.com', 1, socket.inet_aton('1.2.3.4'))])
        self.assertEqual(tm.sniff_dns(bytearray(bad)), {'1.2.3.4': 'x.com'})

    def test_sni(self):
        hello = client_hello('www.netflix.com')
        self.assertEqual(tm.sniff_sni(bytearray(hello)), 'www.netflix.com')
        for cut in range(len(hello)):
            self.assertIsNone(tm.sniff_sni(bytearray(hello[:cut])))
        self.assertIsNone(tm.sniff_sni(bytearray(b'\x17\x03\x03' + b'\x00' * 60)))

    def test_observe_learns_and_counts(self):
        acct = {}
        dns = dns_response('lgtvsdp.com', [('lgtvsdp.com', 1, socket.inet_aton('13.32.1.2'))])
        tx, rx, learned = tm.observe(bytearray(ipv4('192.168.0.1', TV4, 17, udp(53, 4000, dns))), {TV4}, acct)
        self.assertEqual((tx, learned), (0, True))
        self.assertEqual(rx, 20 + 8 + len(dns))
        self.assertEqual(tm.NAMES['13.32.1.2'], 'lgtvsdp.com')
        # an SNI names an unknown address but does not replace a DNS name
        hello = client_hello('other.example.com')
        tm.observe(bytearray(ipv4(TV4, '13.32.1.2', 6, tcp(5000, 443, hello))), {TV4}, acct)
        tm.observe(bytearray(ipv4(TV4, '5.6.7.8', 6, tcp(5000, 443, hello))), {TV4}, acct)
        self.assertEqual(tm.NAMES['13.32.1.2'], 'lgtvsdp.com')
        self.assertEqual(tm.NAMES['5.6.7.8'], 'other.example.com')
        self.assertEqual(acct[('5.6.7.8', 'wan')], [20 + 20 + len(hello), 0])

    def test_names_are_capped(self):
        for i in range(tm.MAX_NAMES + 10):
            tm.learn('10.0.%d.%d' % (i // 256, i % 256), 'h%d.example.com' % i)
        self.assertEqual(len(tm.NAMES), tm.MAX_NAMES)
        self.assertNotIn('10.0.0.0', tm.NAMES)

    def test_categorize(self):
        for name, cat in [
            ('www.netflix.com', 'media'), ('netflix.com', 'media'),
            ('r4---sn-abc.googlevideo.com', 'media'), ('youtubei.googleapis.com', 'media'),
            ('www.google.com', 'google'), ('fonts.gstatic.com', 'google'),
            ('eic.cdpsvc.lgtvcommon.com', 'lg'), ('www.ueiwsp.com', 'lg'), ('snu.lge.com', 'lg'),
            ('ad.lgsmartad.com', 'ads'), ('pagead2.googlesyndication.com', 'ads'),
            ('www.google-analytics.com', 'ads'), ('telemetry.example.com', 'ads'),
            ('d123.cloudfront.net', 'infra'), ('time.cloudflare.com', 'infra'),
            ('pool.ntp.org', 'infra'), ('showtime.example.org', 'other'),
            ('notnetflix.com', 'other'), ('example.com', 'other'), (None, 'other'), ('', 'other'),
        ]:
            self.assertEqual(tm.categorize(name), cat, name)


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        tm.NAMES.clear()
        tm._ROLLUPS.clear()
        tm._CACHE.clear()
        self.now = time.time()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, ts, hosts):
        day = time.strftime('%Y-%m-%d', time.localtime(ts))
        with open(os.path.join(self.dir, 'stats-%s.jsonl' % day), 'a') as f:
            f.write(json.dumps({'ts': ts, 'since': ts - 60, 'hosts': [
                {'ip': ip, 'cls': tm.classify(ip), 'tx': tx, 'rx': rx} for ip, tx, rx in hosts]}) + '\n')

    def test_aggregate_range_and_cache(self):
        self.write(self.now - 3 * 86400, [('8.8.8.8', 100, 200)])
        self.write(self.now - 2 * 86400, [('8.8.8.8', 1, 2), ('192.168.0.1', 5, 5)])
        self.write(self.now - 600, [('8.8.8.8', 10, 20)])
        with open(os.path.join(self.dir, 'stats-%s.jsonl' % time.strftime('%Y-%m-%d')), 'a') as f:
            f.write('not json\n{"ts": "bad"}\n')
        hosts, series = tm.aggregate(self.dir, 1, now=self.now)
        self.assertEqual(hosts, {('8.8.8.8', 'wan'): [10, 20, self.now - 600]})
        self.assertEqual(len(series), 1)
        for _ in range(2):  # the second run answers the middle days from memory
            hosts, _s = tm.aggregate(self.dir, 24 * 7, now=self.now)
            self.assertEqual(hosts[('8.8.8.8', 'wan')][:2], [111, 222])
            self.assertEqual(hosts[('192.168.0.1', 'lan')][:2], [5, 5])
        self.assertTrue(tm._ROLLUPS)
        hosts, _s = tm.aggregate(self.dir, 24 * 7, only=frozenset(['192.168.0.1']), now=self.now)
        self.assertEqual(list(hosts), [('192.168.0.1', 'lan')])

    def test_summary_groups(self):
        tm.learn('8.8.8.8', 'dns.google')
        tm.learn('1.2.3.4', 'ad.lgsmartad.com')
        self.write(self.now - 60, [('8.8.8.8', 10, 20), ('1.2.3.4', 1, 1), ('192.168.0.1', 5, 5),
                                   ('224.0.0.251', 7, 0)])
        code, body = tm.api_response('/api/summary?hours=1', self.dir)
        self.assertEqual(code, 200)
        self.assertEqual([h['ip'] for h in body['hosts']], ['8.8.8.8', '192.168.0.1', '224.0.0.251', '1.2.3.4'])
        self.assertEqual(body['hosts'][0]['cat'], 'infra')
        self.assertEqual(body['groups']['ads'], {'tx': 1, 'rx': 1, 'hosts': 1})
        self.assertEqual(sorted(body['groups']), ['ads', 'infra', 'lan', 'multicast'])
        self.assertEqual(body['bucket'], 60)
        json.dumps(body)
        code, kind = tm.api_response('/api/kind?kind=ads&hours=1', self.dir)
        self.assertEqual((kind['hosts'], [(r['tx'], r['rx']) for r in kind['series']]), (1, [(1, 1)]))
        self.assertEqual(tm.api_response('/api/kind?kind=lan&hours=1', self.dir)[1]['series'][0]['tx'], 5)
        self.assertEqual(tm.api_response('/api/kind?kind=nope&hours=1', self.dir)[1]['series'], [])

    def test_host_status_live_and_404(self):
        self.write(self.now - 60, [('2606:4700::1', 10, 20)])
        code, body = tm.api_response('/api/host?ip=2606%3A4700%3A%3A1&hours=1', self.dir)
        self.assertEqual((code, body['totals'], body['cls']), (200, {'tx': 10, 'rx': 20}, 'wan'))
        self.assertEqual(tm.api_response('/api/host?ip=nonsense', self.dir)[1]['totals'], {'tx': 0, 'rx': 0})
        code, body = tm.api_response('/api/status', self.dir)
        self.assertEqual((body['version'], body['days']), (tm.VERSION, 1))
        self.assertEqual(tm.api_response('/api/live', self.dir)[0], 200)
        self.assertEqual(tm.api_response('/api/nope', self.dir)[0], 404)
        self.assertEqual(tm.api_response('/api/summary?hours=abc', self.dir)[1]['hours'], 24)

    def test_http(self):
        self.assertTrue(tm.http_response('GET /api/status HTTP/1.1\r\n\r\n', self.dir).startswith(b'HTTP/1.0 200'))
        self.assertTrue(tm.http_response('POST / HTTP/1.1\r\n\r\n', self.dir).startswith(b'HTTP/1.0 400'))
        self.assertTrue(tm.http_response('', self.dir).startswith(b'HTTP/1.0 400'))
        page = tm.http_response('GET / HTTP/1.1\r\n\r\n', self.dir)
        self.assertIn(b'text/html', page)
        self.assertIn(b'text/html', tm.http_response('GET /?range=2&kind=ads HTTP/1.1\r\n\r\n', self.dir))

    def test_unix_socket_is_owner_only_and_answers(self):
        path = os.path.join(self.dir, 's.sock')
        open(path, 'w').close()  # a stale one is replaced
        tm.serve_http(path, self.dir)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        c.sendall(b'GET /api/status HTTP/1.0\r\n\r\n')
        data = b''
        while True:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
        c.close()
        self.assertTrue(data.startswith(b'HTTP/1.0 200'))
        self.assertNotIn(b'Access-Control', data)
        self.assertEqual(json.loads(data.split(b'\r\n\r\n', 1)[1].decode())['version'], tm.VERSION)

    def test_clean_up_after_removal(self):
        hook = os.path.join(self.dir, '95-trafficmon')
        sock = os.path.join(self.dir, 's.sock')
        old, tm.HOOK = tm.HOOK, hook
        try:
            open(sock, 'w').close()
            target = os.path.join(self.dir, 'boot.sh')
            open(target, 'w').close()
            os.symlink(target, hook)
            tm.clean_up_after_removal()
            self.assertTrue(os.path.islink(hook))        # it still points at a file: not ours to remove
            os.remove(target)
            tm.INFO['socket'] = (sock, os.stat(sock).st_ino + 1)
            tm.clean_up_after_removal()
            self.assertFalse(os.path.lexists(hook))
            self.assertTrue(os.path.exists(sock))        # another daemon's socket stays
            tm.INFO['socket'] = (sock, os.stat(sock).st_ino)
            tm.clean_up_after_removal()
            self.assertFalse(os.path.exists(sock))
            tm.clean_up_after_removal()                  # nothing there: no error
        finally:
            tm.HOOK = old

    def test_prune(self):
        self.write(self.now - 100 * 86400, [('8.8.8.8', 1, 1)])
        self.write(self.now - 10 * 86400, [('8.8.8.8', 1, 1)])
        open(os.path.join(self.dir, 'names.json'), 'w').close()
        self.assertEqual(tm.prune(self.dir, 0), 0)
        self.assertEqual(tm.prune(self.dir, 90), 1)
        self.assertEqual(len(os.listdir(self.dir)), 2)

    def test_unnamed_address_in_a_known_network(self):
        tm.learn('2606:4700::2', 'example.com')
        self.assertEqual(tm.describe('2a00:86c0:2022::1'), (None, 'Netflix', 'media'))
        self.assertEqual(tm.describe('2606:4700::2'), ('example.com', None, 'other'))
        self.assertEqual(tm.describe('203.0.113.9'), (None, None, 'other'))

    def test_names_roundtrip(self):
        tm.learn('8.8.8.8', 'dns.google')
        tm.save_names(self.dir)
        tm.NAMES.clear()
        tm.load_names(self.dir)
        self.assertEqual(dict(tm.NAMES), {'8.8.8.8': 'dns.google'})


if __name__ == '__main__':
    unittest.main()
