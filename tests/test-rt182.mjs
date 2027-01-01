import http2 from 'node:http2';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';

const bodies = [];
const backend = http.createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  if (req.method === 'POST') bodies.push(body); // Ignore gateway health checks.
  res.end('ok');
});
async function listen(server) {
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  return '127.0.0.1:'+server.address().port;
}
const upstream = await listen(backend);
const reservation = http2.createServer();
const addr = await listen(reservation);
reservation.close();
const gateway = spawn('./build/magnus', ['--port', addr.split(':')[1],
  '--upstream', upstream, '--route', 'path_prefix=/; action=proxy']);
let client;
try {
  for (let attempt = 0; attempt < 100; attempt++) {
    client = http2.connect('http://' + addr);
    try { await once(client, 'connect'); break; }
    catch (err) {
      if (err.code !== 'ECONNREFUSED' || attempt === 99) throw err;
      await delay(25);
    }
  }
  const results = [];
  for (const [ext, last = '', trailer = '', declared = false] of [
    [';ext="unclosed'], ['', ';ext="unclosed'], [';'], [';=val'],
    ['', '', 'X-Check: abc123\r\n', true], ['', '', 'X-Check: abc123\r\n'],
    [';a='], [';a="x"y'], [';a="x\\'], [';a=bad '], [';a="\\\x01"'],
    [';' + 'a'.repeat(255)],
    [';' + 'a'.repeat(254)], [';a="";b=foo', ';flag'], [' \t; a = "x;\\"y\\\\z" ; b', ' ; end']
  ]) {
    const socket = net.connect(Number(addr.split(':')[1]), '127.0.0.1');
    socket.setTimeout(5000, () => socket.destroy(new Error('H1 timeout')));
    socket.write('POST /api/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n' +
      (declared ? 'Trailer: X-Check\r\n' : '') +
      'Transfer-Encoding: chunked\r\n\r\n5' + ext + '\r');
    if (ext.length === 255) await delay(25); // split CRLF at the line limit
    socket.write('\nhello\r\n0' + last +
      '\r\n' + trailer + '\r\n');
    let reply = '';
    for await (const chunk of socket) reply += chunk;
    results.push(Number(reply.split(' ')[1]));
  }
  for (const declared of [true, false]) {
    const req = client.request({':method':'POST', ':path':'/api/echo',
      ...(declared ? {trailer:'x-check'} : {})}, {waitForTrailers:true});
    req.setTimeout(5000, () => req.destroy(new Error('H2 timeout')));
    req.on('wantTrailers', () => req.sendTrailers({'x-check':'abc123'}));
    req.on('error', err => {
      if (err.code !== 'ERR_HTTP2_STREAM_ERROR') throw err;
    });
    req.resume();
    req.end('hello');
    await new Promise(resolve => req.once('close', resolve));
    results.push(req.rstCode);
  }
  console.log('RT-182 H1 status / H2 reset codes', results, bodies);
  assert.deepEqual(results, [...Array(12).fill(400), 200, 200, 200, 1, 1]);
  assert.deepEqual(bodies, ['hello', 'hello', 'hello']);
} finally {
  client?.destroy();
  if (gateway.exitCode === null && gateway.kill()) await once(gateway, 'exit');
  backend.close();
}
