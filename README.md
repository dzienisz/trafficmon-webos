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
- **Stays on the TV.** The data is only readable through the app; nothing listens on the network.

| Only ads & tracking, 7 days | One host |
|---|---|
| ![Ads and tracking](docs/ads.png) | ![One host](docs/host.png) |

The screenshots show made-up traffic (`tools/demo.py`).

## Install

The TV has to be rooted, with the [Homebrew Channel](https://github.com/webosbrew/webos-homebrew-channel)
installed. Install the `.ipk` from the [latest release](https://github.com/dzienisz/trafficmon-webos/releases/latest)
with the Homebrew Channel or `ares-install`, open **Traffic Monitor** and press
**Start counting**. That is all: the app sets everything up through the Homebrew
Channel, and does it again by itself after an update. The first setup can take
half a minute.

## How it works

Three parts, all in the package:

- **`app/index.html`**, the page. Plain ES5 for the web engine of webOS 5
  (Chromium 68); no build step and no libraries. It gets its data from the
  service over Luna.
- **`service/service.js`**, a Luna service (`io.github.dzienisz.trafficmon.service`).
  It runs as root, only while the app is open, and passes the app's questions on
  to the daemon. It also sets the daemon up and removes it. The app has the
  Homebrew Channel's `elevate-service` give it root, the usual way for a
  homebrew service.
- **`service/daemon/trafficmon.py`**, the daemon. It runs all the time on the
  TV's own Python 2.7 with no other dependency, reads every packet on the
  interface of the default route (`AF_PACKET`), adds up bytes per remote
  address, and once a minute appends what it counted to
  `/var/lib/trafficmon/stats-YYYY-MM-DD.jsonl`. It answers the service on a Unix
  socket, `/var/run/trafficmon.sock`, that only root can open.

What this does to the TV:

- `/var/lib/webosbrew/init.d/95-trafficmon` is a symlink to
  `service/daemon/boot.sh` in the installed package, so the daemon starts with
  the TV (two minutes after the boot, at low priority). The script returns at
  once.
- `/var/lib/trafficmon/` holds the data: the daily logs, `names.json`
  (address to name) and `trafficmon.log`. Logs older than 90 days are deleted
  (`--keep-days`).
- The folders of the service are made root's alone to write (the installer
  leaves them writable for everyone), because root runs what is in them.

### Removing the app

webOS runs nothing of a package when it is removed, so the daemon cleans up
after itself: once its own file has been gone for three minutes it removes the
boot link and its socket and ends. On the TV this was written on, that took 161
seconds from the removal. If the TV loses power within those minutes, the link
stays; it points nowhere, and the Homebrew Channel's `run-parts` skips it with
one line of complaint.

The collected data stays in `/var/lib/trafficmon`. To remove everything at once
before removing the app:

```sh
luna-send -n 1 luna://io.github.dzienisz.trafficmon.service/remove '{"data":true}'
```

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

### Who can read the data

- Nothing listens on the network. The daemon's socket is root's, and the
  service is reached over Luna on the TV itself.
- Other apps installed on the TV can call the service: `elevate-service` makes
  the methods of an elevated service public on the TV's Luna bus. Root on the TV
  can read the files.
- **Optional, off by default: a page for a browser on your home network.** With
  the file `/var/lib/trafficmon/lan-access` present, the daemon also answers on
  TCP port 8899 and `http://<tv-address>:8899/` shows the same page as the app.
  There is no password: **every device on your home network can then read which
  hosts the TV contacted and how much.** Switch it on only on a network you
  trust:

  ```sh
  touch /var/lib/trafficmon/lan-access   # rm it to switch off again
  luna-send -n 1 luna://io.github.dzienisz.trafficmon.service/setup '{}'
  ```

### Luna API

`luna://io.github.dzienisz.trafficmon.service/…`

| Method | Parameters | Answer |
|---|---|---|
| `status` | | is the service root, is the boot link there, the daemon's version, start time, interface, amount of data kept |
| `summary` | `hours` | hosts (top 250, most traffic first), totals per kind, traffic over time |
| `host` | `ip`, `hours` | one host: totals and traffic over time |
| `kind` | `kind`, `hours` | all hosts of one kind: traffic over time |
| `live` | `subscribe` | what was counted in the current minute and the rate right now; a subscriber gets the rate every 5 s |
| `setup` | | make the boot link and (re)start the daemon |
| `remove` | `data` | stop the daemon and remove the boot link; with `data: true` also the collected data |

`python trafficmon.py --report --hours 24` prints the top hosts on the TV itself.

## Development

```sh
python3 -m unittest discover tests   # the daemon's tests; it is valid Python 2.7 and 3
python3 tools/demo.py                # the page with made-up traffic on http://127.0.0.1:8899/
npm install -g @webos-tools/cli@3.2.6
sh tools/package.sh dist             # ares-package -> dist/<id>_<version>_all.ipk and the manifest
```

Pushing a tag `v<version>` builds the package with `ares-package` and publishes
it as a release (`.github/workflows/release.yml`). The version is in
`app/appinfo.json`, in `VERSION` of the daemon and in `VERSION` of the page;
`tools/package.sh` refuses to run when they differ, because the page has the
service start the bundled daemon again when the running one reports another
version.

To install a build over SSH:

```sh
scp dist/io.github.dzienisz.trafficmon_*_all.ipk tv:/tmp/tm.ipk
ssh tv "luna-send -w 60000 -n 40 -f luna://com.webos.appInstallService/dev/install \
  '{\"id\":\"com.ares.defaultName\",\"ipkUrl\":\"/tmp/tm.ipk\",\"subscribe\":true}'"
```

Then open the app: an installation resets the service's elevation, and the app
elevates it and restarts the daemon. The web inspector of the app is on port
9998 of the TV.

Developed on an LG OLED55BX3LB (webOS 5.6.2). MIT licence.
