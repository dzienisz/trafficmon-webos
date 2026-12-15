// The Luna service of Traffic Monitor, for the Node.js 8 of webOS 5 and later.
//
// The counting is done by daemon/trafficmon.py, which runs all the time and
// answers only on a Unix socket that root alone can open. This service is the
// way to its data: it runs as root (the app has the Homebrew Channel elevate
// it), asks the daemon and hands the answer to the app over Luna. It also
// sets the daemon up and removes it. Nothing here listens on the network.
//
//   status                     is the service root, is the boot link there, what the daemon says
//   summary {hours}            hosts, totals per kind, traffic over time
//   host    {ip, hours}        one host
//   kind    {kind, hours}      all hosts of one kind
//   live    {subscribe}        the rate right now, again every 5 s for a subscriber
//   setup                      make the boot link and (re)start the daemon
//   remove  {data}             stop the daemon, remove the boot link, with data: true also the data
//   exit                       end this process (after the elevation, so that the next call starts it as root)
var Service = require('webos-service');
var childProcess = require('child_process');
var fs = require('fs');
var http = require('http');
var path = require('path');

var ID = 'io.github.dzienisz.trafficmon.service';
var SOCKET = '/var/run/trafficmon.sock';
var DATA = '/var/lib/trafficmon';
var HOOK = '/var/lib/webosbrew/init.d/95-trafficmon';
var BOOT = path.join(__dirname, 'daemon', 'boot.sh');
var KINDS = ['ads', 'lg', 'media', 'google', 'infra', 'other', 'lan', 'multicast'];

var service = new Service(ID);

function isRoot() {
  return process.getuid() === 0;
}

function fail(message, code, text) {
  message.respond({ returnValue: false, errorCode: code, errorText: text });
}

function needRoot(message) {
  if (isRoot()) return false;
  fail(message, 'NOT_ROOT', 'The service does not run as root yet. Open the Traffic Monitor app to set it up.');
  return true;
}

// GET a path of the daemon's API; done(error text or null, the JSON answer)
function ask(apiPath, done) {
  var finished = false;
  function end(err, body) {
    if (finished) return;
    finished = true;
    done(err, body);
  }
  var req = http.get({ socketPath: SOCKET, path: apiPath }, function (res) {
    var chunks = [];
    res.on('data', function (chunk) { chunks.push(chunk); });
    res.on('end', function () {
      var body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString());
      } catch (e) {
        return end('The daemon sent something that is not JSON.');
      }
      if (res.statusCode !== 200) return end(body.error || 'The daemon answered ' + res.statusCode + '.');
      end(null, body);
    });
  });
  req.setTimeout(30000, function () {
    req.abort();
    end('The daemon did not answer in time.');
  });
  req.on('error', function (e) {
    end(e.code === 'ENOENT' || e.code === 'ECONNREFUSED' ? 'The daemon is not running.' : 'The daemon cannot be reached: ' + e.message);
  });
}

function hours(payload) {
  var h = Number(payload.hours);
  return h > 0 && h <= 24 * 90 ? h : 24;
}

// ask the daemon and pass its answer on
function relay(message, apiPath) {
  if (needRoot(message)) return;
  ask(apiPath, function (err, body) {
    if (err) return fail(message, 'DAEMON', err);
    body.returnValue = true;
    message.respond(body);
  });
}

function hookOk() {
  try {
    return fs.readlinkSync(HOOK) === BOOT;
  } catch (e) {
    return false;
  }
}

// Node.js 8 on webOS now and then fails to start a child process; try a few times
function run(args, detached, tries, done) {
  var child, finished = false;
  function end(err) {
    if (finished) return;
    finished = true;
    if (err && tries > 1) return setTimeout(function () { run(args, detached, tries - 1, done); }, 300);
    done(err);
  }
  try {
    child = childProcess.spawn('/bin/sh', [BOOT].concat(args), { detached: detached, stdio: 'ignore' });
  } catch (e) {
    return end(e);
  }
  child.on('error', end);
  child.on('exit', function (code) { end(code === 0 ? null : new Error('boot.sh ' + args.join(' ') + ' ended with ' + code)); });
  if (detached) child.unref();
}

service.register('status', function (message) {
  var out = { returnValue: true, root: isRoot(), hook: hookOk(), daemon: null };
  if (!out.root) return message.respond(out);
  ask('/api/status', function (err, body) {
    if (!err) out.daemon = body;
    message.respond(out);
  });
});

service.register('summary', function (message) {
  relay(message, '/api/summary?hours=' + hours(message.payload));
});

service.register('host', function (message) {
  var ip = String(message.payload.ip || '');
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(ip)) return fail(message, 'BAD_PARAM', 'ip is not an address');
  relay(message, '/api/host?ip=' + encodeURIComponent(ip) + '&hours=' + hours(message.payload));
});

service.register('kind', function (message) {
  var kind = String(message.payload.kind || '');
  if (KINDS.indexOf(kind) < 0) return fail(message, 'BAD_PARAM', 'kind is one of ' + KINDS.join(', '));
  relay(message, '/api/kind?kind=' + kind + '&hours=' + hours(message.payload));
});

// An open subscription also keeps this process from ending when idle, so the
// app subscribes while it is on screen and every call is answered at once.
var subscribers = {};
var liveTimer = null;

function pushLive() {
  ask('/api/live', function (err, body) {
    var out = err
      ? { returnValue: false, subscribed: true, errorCode: 'DAEMON', errorText: err }
      : { returnValue: true, subscribed: true, rate: body.rate };
    Object.keys(subscribers).forEach(function (token) { subscribers[token].respond(out); });
  });
}

service.register('live', function (message) {
  if (needRoot(message)) return;
  var subscribed = !!message.isSubscription;
  if (subscribed) {
    subscribers[message.uniqueToken] = message;
    if (!liveTimer) liveTimer = setInterval(pushLive, 5000);
  }
  ask('/api/live', function (err, body) {
    if (err) return message.respond({ returnValue: false, subscribed: subscribed, errorCode: 'DAEMON', errorText: err });
    body.returnValue = true;
    body.subscribed = subscribed;
    message.respond(body);
  });
}, function (message) {
  delete subscribers[message.uniqueToken];
  if (!Object.keys(subscribers).length && liveTimer) {
    clearInterval(liveTimer);
    liveTimer = null;
  }
});

service.register('setup', function (message) {
  if (needRoot(message)) return;
  try {
    if (!fs.existsSync('/usr/bin/python')) throw new Error('This TV has no /usr/bin/python.');
    if (!fs.existsSync(path.dirname(HOOK))) {
      throw new Error(path.dirname(HOOK) + ' is missing: is the Homebrew Channel installed and rooted?');
    }
    // The installer leaves the service's folders writable for everyone; what root runs from
    // them at every boot should be root's alone to change.
    [__dirname, path.dirname(BOOT), BOOT, path.join(path.dirname(BOOT), 'trafficmon.py'), __filename].forEach(function (p) {
      fs.chownSync(p, 0, 0);
      fs.chmodSync(p, 493); // 0755
    });
    // a link, not a copy: it stops working when the app is removed, and the daemon then removes it
    try { fs.unlinkSync(HOOK); } catch (e) { /* not there */ }
    fs.symlinkSync(BOOT, HOOK);
  } catch (e) {
    return fail(message, 'SETUP', e.message);
  }
  // boot.sh returns at once; the app then asks status until the daemon answers
  run(['restart'], true, 3, function (err) {
    if (err) return fail(message, 'SETUP', 'The daemon could not be started: ' + err.message);
    message.respond({ returnValue: true });
  });
});

service.register('remove', function (message) {
  if (needRoot(message)) return;
  var data = message.payload.data === true;
  run(['stop'], false, 3, function (err) {
    if (err) return fail(message, 'REMOVE', 'The daemon could not be stopped: ' + err.message);
    try { fs.unlinkSync(HOOK); } catch (e) { /* not there */ }
    if (data) childProcess.spawnSync('/bin/rm', ['-rf', DATA]);
    message.respond({ returnValue: true, dataRemoved: data });
  });
});

service.register('exit', function (message) {
  message.respond({ returnValue: true });
  setTimeout(function () { process.exit(0); }, 200);
});
