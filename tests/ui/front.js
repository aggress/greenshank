// The test stand-in for nginx: TLS for greenshank.example.com in front of ui_world's
// unix socket, with the headers the sign-in proxy sets (the sign-in is taken as alice), and a CONNECT
// proxy that tunnels only that name to it, for Firefox and WebKit.
//
//   node front.js <socket> <cert.pem> <key.pem>
//
// Prints one JSON line, {"tls": <port>, "proxy": <port>}, then runs until its stdin closes
// (run.sh holds it open).
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');

const [sock, cert, key] = process.argv.slice(2);
const NAME = 'greenshank.example.com';

// What nginx sets over whatever the client sent (an empty value means nginx drops it).
const SET = {
  'remote-user': 'alice', 'remote-groups': 'admins', 'remote-name': 'Alice', 'remote-email': '',
  host: NAME, 'x-forwarded-proto': 'https', 'x-forwarded-host': NAME, 'x-forwarded-for': '127.0.0.1',
  'x-real-ip': '127.0.0.1', 'x-forwarded-port': '', 'x-forwarded-prefix': '', 'x-forwarded-uri': '',
  'x-forwarded-method': '', 'x-forwarded-ssl': '', 'x-forwarded-server': '', forwarded: '',
  'x-original-url': '', 'x-original-method': '', connection: '', cookie: '',
};

const tls = https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (q, r) => {
  const headers = {};
  for (const [k, v] of Object.entries(q.headers)) if (!(k in SET)) headers[k] = v;
  for (const [k, v] of Object.entries(SET)) if (v !== '') headers[k] = v;
  const up = http.request({ socketPath: sock, method: q.method, path: q.url, headers }, (a) => {
    r.writeHead(a.statusCode, a.headers);
    a.pipe(r);
  });
  up.on('error', () => { if (!r.headersSent) r.writeHead(502); r.end('app down\n'); });
  q.pipe(up);
});

const proxy = http.createServer((q, r) => { r.writeHead(403); r.end(); });
proxy.on('connect', (q, s) => {
  if (q.url !== `${NAME}:443`) { s.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return; }
  const up = net.connect(tls.address().port, '127.0.0.1', () => {
    s.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    up.pipe(s);
    s.pipe(up);
  });
  up.on('error', () => s.destroy());
  s.on('error', () => up.destroy());
});

tls.listen(0, '127.0.0.1', () => proxy.listen(0, '127.0.0.1', () => {
  console.log(JSON.stringify({ tls: tls.address().port, proxy: proxy.address().port }));
}));

process.stdin.on('end', () => process.exit(0));
process.stdin.resume();
