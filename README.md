# Traffic Monitor for webOS TV

See what your rooted LG webOS TV talks to: how many bytes it sends to and
receives from every remote host, what kind of host that is, and when.

![Overview](docs/overview.png)

- **Every host, with a name.** Names come from the DNS answers and TLS server
  names the TV's own traffic carries. Nothing is looked up, so the monitor adds
  no traffic of its own.
- **Kinds.** Ads & tracking, LG, streaming, Google, CDN & cloud, other internet,
  home network, discovery. Select a kind to list its hosts and chart only its traffic.
- **Time ranges.** The last hour, 24 hours, 7 days or 30 days.
- **Per-host chart.** Select a host to see when it was active.
- **Made for the remote.** Arrows, OK and Back; the pointer and the wheel work too.
- **From a laptop or phone.** Open `http://<tv-address>:8899/` for the same page.

| Only ads & tracking, 7 days | One host |
|---|---|
| ![Ads and tracking](docs/ads.png) | ![One host](docs/host.png) |

The screenshots show made-up traffic (`tools/demo.py`).

## Install

The TV has to be rooted, with the [Homebrew Channel](https://github.com/webosbrew/webos-homebrew-channel)
installed. Install the `.ipk` from the [latest release](https://github.com/dzienisz/trafficmon-webos/releases/latest)
with the Homebrew Channel or `ares-install`, open **Traffic Monitor** and press
**Start counting**. That is all: the app sets its counting daemon up through the
Homebrew Channel's root service, and starts the new one by itself after an update.

## How it works

Two parts, both in the package:

- **`app/daemon/trafficmon.py`**, the daemon. It runs on the TV's own Python 2.7
  with no other dependency, reads every packet on the interface of the default
  route (`AF_PACKET`), adds up bytes per remote address, and once a minute appends
  what it counted to `/var/lib/trafficmon/stats-YYYY-MM-DD.jsonl`. It also
  answers HTTP on port 8899: a small JSON API and the page itself.
- **`app/index.html`**, the page. Plain ES5 for the web engine of webOS 5
  (Chromium 68); no build step and no libraries.

What the daemon does to the TV:

- `/var/lib/webosbrew/init.d/95-trafficmon` is a symlink to `daemon/boot.sh` in
  the app's folder, so the daemon starts with the TV (two minutes after the
  boot, at low priority) and the link is dead once the app is removed.
- `/var/lib/trafficmon/` holds the data: the daily logs, `names.json`
  (address to name) and `trafficmon.log`. Logs older than 90 days are deleted
  (`--keep-days`).
- Removing the app stops the daemon within ten minutes. The data stays; delete
  `/var/lib/trafficmon` to remove it. To stop the daemon and remove the boot link
  by hand: `sh <app folder>/daemon/install.sh remove`.

### What it can and cannot tell you

- It sees addresses, sizes and names, never content: the traffic is encrypted.
- It counts while it runs. Traffic in the first two minutes after a boot is
  not counted.
- A host has a name only if the TV asked DNS for it, or said it in a TLS
  handshake, while the daemon was running. An address without a name in a known
  network range is shown as that network ("Netflix network").
- The kind is a guess from the name (the rules are `CATEGORIES` in the daemon).
  Much of what a TV sends to its maker or to advertisers goes to hosts on Amazon
  or Akamai; with a name those count as what they are, without one as CDN & cloud.
- The API has no password and answers anyone on your home network, read-only.
  It shows which hosts the TV contacted.

### API

`GET http://<tv>:8899/api/…`, all JSON:

| Path | Answer |
|---|---|
| `summary?hours=24` | hosts (top 250, most traffic first), totals per kind, traffic over time |
| `host?ip=…&hours=24` | one host: totals and traffic over time |
| `kind?kind=ads&hours=24` | all hosts of one kind: traffic over time |
| `live` | what was counted in the current minute, and the rate right now |
| `status` | daemon version, start time, interface, amount of data kept |

`python trafficmon.py --report --hours 24` prints the top hosts on the TV itself.

## Development

```sh
python3 -m unittest discover tests   # the daemon's tests; it is valid Python 2.7 and 3
python3 tools/demo.py                # the page with made-up traffic on http://127.0.0.1:8899/
python3 build_ipk.py                 # -> io.github.dzienisz.trafficmon_<version>_all.ipk
python3 make_manifest.py             # the manifest for a release
```

`build_ipk.py` writes the package without `ares-package`. The version is in
`app/appinfo.json`, in `VERSION` of the daemon and in `VERSION` of the page;
the build refuses to run when they differ, because the page starts the bundled
daemon again when the running one reports another version.

To install a build over SSH:

```sh
scp io.github.dzienisz.trafficmon_*_all.ipk tv:/tmp/tm.ipk
ssh tv "luna-send -w 60000 -n 12 -f luna://com.webos.appInstallService/dev/install \
  '{\"id\":\"com.ares.defaultName\",\"ipkUrl\":\"/tmp/tm.ipk\",\"subscribe\":true}'"
```

The running daemon notices the new file within a minute and starts itself again.

Developed on an LG OLED55BX3LB (webOS 5.6.2). MIT licence.
