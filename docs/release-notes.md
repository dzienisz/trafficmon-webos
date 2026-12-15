Changes asked for in the review of the listing (webosbrew/apps-repo#363).

- **The data goes over Luna.** The app now reads the daemon through its own Luna service
  (`io.github.dzienisz.trafficmon.service`) instead of HTTP on port 8899.
- **Nothing listens on the network any more.** The daemon answers on a Unix socket that only root can open.
  The page for a browser on the home network is off by default; the README says how to switch it on and
  what that exposes.
- **Removing the app cleans up.** The daemon notices that its files are gone, removes its boot link and
  socket and stops, within about three minutes. The service has a `remove` method that does it at once and
  can delete the data too.
- **Built with `ares-package`**, by a workflow on every tag. The manifest says `"rootRequired": true`.
- The daemon ignores a hang-up of whatever started it, and the folders root runs it from are no longer
  writable for everyone.

Upgrading from 0.4.0: install, open the app once. It moves the daemon and the boot link by itself and keeps
the collected data. If you used `http://<tv>:8899/` from a laptop, switch it on again as the README describes.
