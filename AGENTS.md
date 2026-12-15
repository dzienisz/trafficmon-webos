# Notes for agents

- Tests: `python3 -m unittest discover tests`. Page with made-up data: `python3 tools/demo.py`.
  Package: `sh tools/package.sh dist` (needs `ares-package` from `@webos-tools/cli@3.2.6` on PATH).
- Three parts: `app/index.html` (page) asks `service/service.js` (Luna service, root, Node.js 8.12 on webOS 5)
  which asks `service/daemon/trafficmon.py` (always running) on a root-only Unix socket. Nothing listens on the
  network unless `/var/lib/trafficmon/lan-access` exists.
- `service/daemon/trafficmon.py` must stay valid Python 2.7 **and** 3. The TV's Python 2.7 has no
  `argparse`, `logging`, `unittest`, `py_compile` or `BaseHTTPServer`; check a module exists there before importing it.
- `app/index.html` targets Chromium 68 (webOS 5): ES5 only, no flex `gap`, no `??`/`?.`. It is laid out for
  1920x1080 and scaled by `fit()`.
- `service/service.js` targets Node.js 8.12: no `??`, `?.`, `fs.rmSync`, global `URL`. `webos-service` has
  built-in methods `info` and `quit`; do not register those names.
- One version in three places (`app/appinfo.json`, `VERSION` in the daemon, `VERSION` in the page); the build checks it.
- Rules of webosbrew/apps-repo for apps that change the TV: the init.d entry is a symlink into the package's
  folder, returns at once, and nothing harmful is left after an uninstall (the daemon removes its own boot link).
- webOS runs no maintainer scripts (`postinst`, `prerm`); an installation resets the service's elevation.
- On the TV, test only this app's hook (`sh .../daemon/boot.sh`), never `run-parts /var/lib/webosbrew/init.d`:
  that runs every other app's boot script again. Start nothing long-lived from an `ssh -tt` session without
  `trap '' HUP`.
- Screenshots in `docs/` come from `tools/demo.py` (made-up traffic), never from a real TV.
