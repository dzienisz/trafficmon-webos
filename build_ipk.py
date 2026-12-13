#!/usr/bin/env python3
"""Build an .ipk (ar archive) from app/ without external tools.

ipk = ar(debian-binary, control.tar.gz, data.tar.gz)
Output: io.github.dzienisz.trafficmon_<ver>_all.ipk
"""
import io
import json
import os
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, 'app')

with open(os.path.join(APP, 'appinfo.json')) as f:
    info = json.load(f)
pkg_id = info['id']
version = info['version']
out = os.path.join(HERE, '%s_%s_all.ipk' % (pkg_id, version))


def mode(name):
    return 0o755 if name.endswith(('.sh', '.py')) else 0o644


def tar_gz(entries):
    """entries: [(arcname, bytes|None)] — None means a directory entry."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as t:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime = int(time.time())
            if data is None:
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                t.addfile(ti)
            else:
                ti.mode = mode(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def read(*parts):
    with open(os.path.join(*parts), 'rb') as f:
        return f.read()


# one version everywhere: the page starts the bundled daemon again when the one
# that runs reports another version
for path, pattern in ((os.path.join(APP, 'index.html'), "var VERSION = '%s';"),
                      (os.path.join(APP, 'daemon', 'trafficmon.py'), "VERSION = '%s'")):
    if (pattern % version).encode() not in read(path):
        raise SystemExit('%s does not say version %s' % (path, version))

size = 0
files = []
dirs = []
for root, subdirs, names in os.walk(APP):
    subdirs[:] = sorted(d for d in subdirs if d != '__pycache__')
    rel = os.path.relpath(root, APP)
    rel = '' if rel == '.' else rel.replace(os.sep, '/') + '/'
    if rel:
        dirs.append(rel)
    for name in sorted(names):
        if name.startswith('.') or name.endswith('.pyc'):
            continue
        data = read(root, name)
        size += len(data)
        files.append((rel + name, data))

control = tar_gz([('control', ('''\
Package: %s
Version: %s
Section: misc
Priority: optional
Architecture: all
Installed-Size: %d
Maintainer: dzienisz <nobody@example.com>
Description: Traffic Monitor - what the TV talks to, per remote host
webOS-Package-Format-Version: 2
webOS-Packager-Version: x.y.x
''' % (pkg_id, version, size)).encode())])

appdir = 'usr/palm/applications/%s/' % pkg_id
pkgdir = 'usr/palm/packages/%s/' % pkg_id
packageinfo = json.dumps({'id': pkg_id, 'version': version, 'app': pkg_id}, indent=2).encode()
data = tar_gz(
    [('usr/', None), ('usr/palm/', None), ('usr/palm/applications/', None),
     ('usr/palm/packages/', None), (appdir, None), (pkgdir, None)]
    + [(appdir + d, None) for d in dirs]
    + [(appdir + name, body) for name, body in files]
    + [(pkgdir + 'packageinfo.json', packageinfo)])


def ar_member(name, payload):
    hdr = ('%-16s%-12d%-6d%-6d%-8o%-10d`\n' % (
        name, int(time.time()), 0, 0, 0o100644, len(payload))).encode()
    return hdr + payload + (b'\n' if len(payload) % 2 else b'')


ipk = (b'!<arch>\n'
       + ar_member('debian-binary', b'2.0\n')
       + ar_member('control.tar.gz', control)
       + ar_member('data.tar.gz', data))
with open(out, 'wb') as f:
    f.write(ipk)

import hashlib
print('%s  sha256=%s  %d bytes' % (
    os.path.basename(out), hashlib.sha256(ipk).hexdigest(), len(ipk)))
