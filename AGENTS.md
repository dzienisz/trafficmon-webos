# Notes for agents

- Tests: `python3 -m unittest discover tests`. Page with made-up data: `python3 tools/demo.py`. Package: `python3 build_ipk.py`.
- `app/daemon/trafficmon.py` must stay valid Python 2.7 **and** 3. The TV's Python 2.7 has no
  `argparse`, `logging`, `unittest`, `py_compile` or `BaseHTTPServer`; check a module exists there before importing it.
- `app/index.html` targets Chromium 68 (webOS 5): ES5 only, no flex `gap`, no `??`/`?.`. It is laid out for
  1920x1080 and scaled by `fit()`.
- One version in three places (`app/appinfo.json`, `VERSION` in the daemon, `VERSION` in the page); the build checks it.
- Boot hook rules of webosbrew/apps-repo: the init.d entry is a symlink into the app folder, returns at once,
  and nothing harmful is left after an uninstall.
- Screenshots in `docs/` come from `tools/demo.py` (made-up traffic), never from a real TV.
