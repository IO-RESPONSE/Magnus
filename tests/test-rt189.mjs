import http2 from 'node:http2';
import {spawn, execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// RT-189 regression test: H2/gRPC response trailer propagation across both
// cleartext H2C and TLS HTTP/2 (h2). Verifies lossless delivery up to the
// practical ceilings (64 custom trailers, 256B names, 16 KiB values, 32 KiB
// total), Trailers-Only parity, RT-146 forbidden-name filtering, explicit
// RST_STREAM(INTERNAL_ERROR) on every overflow boundary (never silent
// truncation or drop), and sibling/pooled connection survival after overflow.

const GRPC_OK_BODY = Buffer.from([0, 0, 0, 0, 2, 0x6f, 0x6b]);
const DETAILS_RAW_320 = Buffer.alloc(240, 0x42);
const DETAILS_B64_320 = DETAILS_RAW_320.toString('base64'); // 320B
const DETAILS_RAW_4096 = Buffer.alloc(3072, 0x5a);
const DETAILS_B64_4096 = DETAILS_RAW_4096.toString('base64'); // 4096B

const NAME_62 = 'x-' + 'a'.repeat(60);
const NAME_63 = 'x-' + 'b'.repeat(61);
const NAME_64 = 'x-' + 'c'.repeat(62);
const NAME_80 = 'x-' + 'd'.repeat(78);
const NAME_128 = 'x-' + 'e'.repeat(126);
const NAME_256 = 'x-' + 'f'.repeat(254);
const NAME_257 = 'x-' + 'g'.repeat(255);

const backend = http2.createServer({
  settings: {maxHeaderListSize: 131072},
});

backend.on('stream', (stream, headers) => {
  stream.on('error', () => {});
  const p = headers[':path'];
  if (p === '/grpc.Test/Normal') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({'grpc-status': '0', 'x-ok': 'yes'});
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/LongValues') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '3',
        'grpc-message': 'm'.repeat(300),
        'x-val-191': '1'.repeat(191),
        'x-val-192': '2'.repeat(192),
        'x-val-193': '3'.repeat(193),
        'x-val-256': '4'.repeat(256),
        'x-val-2048': '5'.repeat(2048),
        'grpc-status-details-bin': DETAILS_B64_4096,
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/MaxSingleValue') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        'x-max-val': 'v'.repeat(16384),
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/Many64WithForbidden') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      const tr = {
        'grpc-status': '0',
        'grpc-message': 'ok-64',
        'content-length': '999',
        'set-cookie': 'bad=1',
        'cache-control': 'no-store',
      };
      for (let i = 0; i < 64; i++) {
        tr[`x-tr-${String(i).padStart(2, '0')}`] = `val-${i}`;
      }
      stream.sendTrailers(tr);
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/LongNames') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        [NAME_62]: 'ok-62',
        [NAME_63]: 'ok-63',
        [NAME_64]: 'ok-64',
        [NAME_80]: 'ok-80',
        [NAME_128]: 'ok-128',
        [NAME_256]: 'ok-256',
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/TrailersOnly') {
    stream.respond({
      ':status': 200,
      'content-type': 'application/grpc',
      'grpc-status': '3',
      'grpc-message': 't'.repeat(300),
      'grpc-status-details-bin': DETAILS_B64_320,
      [NAME_128]: 'to-128',
    }, {endStream: true});
    return;
  }
  if (p === '/grpc.Test/HeaderTrailerCollision') {
    stream.respond({
      ':status': 200,
      'content-type': 'application/grpc',
      'x-dup': 'from-header',
    }, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        'x-dup': 'from-trailer-' + 'z'.repeat(300),
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowValue') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        'x-over-val': 'x'.repeat(16385),
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowMessage') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '3',
        'grpc-message': 'm'.repeat(16385),
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowCount') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      const tr = {'grpc-status': '0'};
      for (let i = 0; i < 65; i++) {
        tr[`x-tr-${String(i).padStart(2, '0')}`] = `v-${i}`;
      }
      stream.sendTrailers(tr);
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowName') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        [NAME_257]: 'too-long-name',
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowTotalBytes') {
    stream.respond({':status': 200, 'content-type': 'application/grpc'}, {waitForTrailers: true});
    stream.on('wantTrailers', () => {
      stream.sendTrailers({
        'grpc-status': '0',
        'x-big-1': 'a'.repeat(12000),
        'x-big-2': 'b'.repeat(12000),
        'x-big-3': 'c'.repeat(12000),
      });
    });
    stream.end(GRPC_OK_BODY);
    return;
  }
  if (p === '/grpc.Test/OverflowTrailersOnly') {
    stream.respond({
      ':status': 200,
      'content-type': 'application/grpc',
      'grpc-status': '3',
      'grpc-status-details-bin': 'q'.repeat(16385),
    }, {endStream: true});
    return;
  }
  stream.respond({':status': 404}, {endStream: true});
});

async function listen(srv) {
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  return '127.0.0.1:' + srv.address().port;
}

async function rpcOk(client, rpcPath) {
  const req = client.request({
    ':method': 'POST',
    ':path': rpcPath,
    'te': 'trailers',
    'content-type': 'application/grpc',
  });
  let headers = null;
  let trailers = null;
  const chunks = [];
  req.on('response', h => { headers = h; });
  req.on('trailers', t => { trailers = t; });
  req.on('data', c => chunks.push(c));
  req.setTimeout(5000, () => req.destroy(new Error(`RPC stalled: ${rpcPath}`)));
  req.end();
  await once(req, 'end');
  return {headers, trailers, body: Buffer.concat(chunks)};
}

async function rpcExpectStreamError(client, rpcPath) {
  const req = client.request({
    ':method': 'POST',
    ':path': rpcPath,
    'te': 'trailers',
    'content-type': 'application/grpc',
  });
  let sawTrailers = false;
  req.on('trailers', () => { sawTrailers = true; });
  req.on('data', () => {});
  req.setTimeout(5000, () => req.destroy(new Error(`Overflow RPC stalled: ${rpcPath}`)));
  req.end();
  const [err] = await once(req, 'error');
  assert.equal(sawTrailers, false, `${rpcPath}: must not emit truncated/partial trailers`);
  assert.equal(err.code, 'ERR_HTTP2_STREAM_ERROR', `${rpcPath}: expected stream error, got ${err}`);
  assert.equal(req.rstCode, http2.constants.NGHTTP2_INTERNAL_ERROR,
    `${rpcPath}: expected INTERNAL_ERROR(2), got rstCode=${req.rstCode}`);
}

async function runSuite(label, client) {
  // 1. Long values & grpc-status-details-bin (4096B base64) + 300B grpc-message
  {
    const {headers, trailers, body} = await rpcOk(client, '/grpc.Test/LongValues');
    assert.equal(headers[':status'], 200, `${label} LongValues status`);
    assert.deepEqual(body, GRPC_OK_BODY);
    assert.equal(trailers['grpc-status'], '3');
    assert.equal(trailers['grpc-message'], 'm'.repeat(300));
    assert.equal(trailers['x-val-191'], '1'.repeat(191));
    assert.equal(trailers['x-val-192'], '2'.repeat(192));
    assert.equal(trailers['x-val-193'], '3'.repeat(193));
    assert.equal(trailers['x-val-256'], '4'.repeat(256));
    assert.equal(trailers['x-val-2048'], '5'.repeat(2048));
    assert.equal(trailers['grpc-status-details-bin'], DETAILS_B64_4096);
    assert.deepEqual(Buffer.from(trailers['grpc-status-details-bin'], 'base64'), DETAILS_RAW_4096);
  }

  // 2. Exact max single value (16384B)
  {
    const {trailers} = await rpcOk(client, '/grpc.Test/MaxSingleValue');
    assert.equal(trailers['grpc-status'], '0');
    assert.equal(trailers['x-max-val'], 'v'.repeat(16384));
  }

  // 3. 64 custom trailers + RT-146 forbidden-name filtering
  {
    const {trailers} = await rpcOk(client, '/grpc.Test/Many64WithForbidden');
    assert.equal(trailers['grpc-status'], '0');
    assert.equal(trailers['grpc-message'], 'ok-64');
    assert.equal('content-length' in trailers, false, `${label} content-length leaked`);
    assert.equal('set-cookie' in trailers, false, `${label} set-cookie leaked`);
    assert.equal('cache-control' in trailers, false, `${label} cache-control leaked`);
    for (let i = 0; i < 64; i++) {
      assert.equal(trailers[`x-tr-${String(i).padStart(2, '0')}`], `val-${i}`,
        `${label} missing trailer x-tr-${i}`);
    }
  }

  // 4. Long trailer names (62, 63, 64, 80, 128, 256B)
  {
    const {trailers} = await rpcOk(client, '/grpc.Test/LongNames');
    assert.equal(trailers['grpc-status'], '0');
    assert.equal(trailers[NAME_62], 'ok-62');
    assert.equal(trailers[NAME_63], 'ok-63');
    assert.equal(trailers[NAME_64], 'ok-64');
    assert.equal(trailers[NAME_80], 'ok-80');
    assert.equal(trailers[NAME_128], 'ok-128');
    assert.equal(trailers[NAME_256], 'ok-256');
  }

  // 5. Trailers-Only with 320B grpc-status-details-bin, 300B grpc-message, 128B name
  {
    const {headers, trailers} = await rpcOk(client, '/grpc.Test/TrailersOnly');
    assert.equal(headers[':status'], 200);
    assert.equal(headers['content-type'], 'application/grpc');
    assert.equal(trailers['grpc-status'], '3');
    assert.equal(trailers['grpc-message'], 't'.repeat(300));
    assert.equal(trailers['grpc-status-details-bin'], DETAILS_B64_320);
    assert.deepEqual(Buffer.from(trailers['grpc-status-details-bin'], 'base64'), DETAILS_RAW_320);
    assert.equal(trailers[NAME_128], 'to-128');
  }

  // 6. Header and trailer with the same custom name stay distinct and intact
  {
    const {headers, trailers} = await rpcOk(client, '/grpc.Test/HeaderTrailerCollision');
    assert.equal(headers['x-dup'], 'from-header');
    assert.equal(trailers['x-dup'], 'from-trailer-' + 'z'.repeat(300));
  }

  // 7. Every overflow ceiling fails the stream explicitly with RST_STREAM(INTERNAL_ERROR),
  //    and a follow-up sibling RPC on the same client+upstream connection succeeds.
  for (const overflowPath of [
    '/grpc.Test/OverflowValue',
    '/grpc.Test/OverflowMessage',
    '/grpc.Test/OverflowCount',
    '/grpc.Test/OverflowName',
    '/grpc.Test/OverflowTotalBytes',
    '/grpc.Test/OverflowTrailersOnly',
  ]) {
    await rpcExpectStreamError(client, overflowPath);
    const sibling = await rpcOk(client, '/grpc.Test/Normal');
    assert.equal(sibling.trailers['grpc-status'], '0', `${label} sibling after ${overflowPath}`);
    assert.equal(sibling.trailers['x-ok'], 'yes');
  }

  // 8. Concurrent overflow + healthy sibling on the same multiplexed connection
  {
    const [ovRes, okRes] = await Promise.allSettled([
      rpcExpectStreamError(client, '/grpc.Test/OverflowCount'),
      rpcOk(client, '/grpc.Test/LongValues'),
    ]);
    assert.equal(ovRes.status, 'fulfilled', `${label} concurrent overflow check failed: ${ovRes.reason}`);
    assert.equal(okRes.status, 'fulfilled', `${label} concurrent sibling failed: ${okRes.reason}`);
    assert.equal(okRes.value.trailers['grpc-status-details-bin'], DETAILS_B64_4096);
  }
  console.log(`RT-189 ${label}: PASS`);
}

const upstream = await listen(backend);
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'magnus-rt189-'));
const certPath = path.join(tmpDir, 'cert.pem');
const keyPath = path.join(tmpDir, 'key.pem');
execFileSync('openssl', [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', keyPath, '-out', certPath,
  '-days', '1', '-subj', '/CN=127.0.0.1',
], {stdio: 'ignore'});

async function reservePort() {
  const s = http2.createServer();
  const addr = await listen(s);
  s.close();
  return addr.split(':')[1];
}

async function waitConnect(url, opts = {}) {
  let client;
  for (let i = 0; i < 100; i++) {
    client = http2.connect(url, {settings: {maxHeaderListSize: 131072}, ...opts});
    try {
      await once(client, 'connect');
      return client;
    } catch (err) {
      client.destroy();
      if (err.code !== 'ECONNREFUSED' && err.code !== 'ECONNRESET') throw err;
      await delay(25);
    }
  }
  throw new Error(`Could not connect to ${url}`);
}

const h2cPort = await reservePort();
const tlsPort = await reservePort();
const gwH2c = spawn('./build/magnus', [
  '--port', h2cPort,
  '--grpc-upstream', upstream,
  '--route', 'path_prefix=/; action=grpc',
], {stdio: 'inherit'});
const gwTls = spawn('./build/magnus', [
  '--port', tlsPort,
  '--tls-cert', certPath,
  '--tls-key', keyPath,
  '--grpc-upstream', upstream,
  '--route', 'path_prefix=/; action=grpc',
], {stdio: 'inherit'});

let cH2c;
let cTls;
try {
  cH2c = await waitConnect(`http://127.0.0.1:${h2cPort}`);
  await runSuite('h2c', cH2c);

  cTls = await waitConnect(`https://127.0.0.1:${tlsPort}`, {rejectUnauthorized: false});
  await runSuite('tls-h2', cTls);
} finally {
  cH2c?.destroy();
  cTls?.destroy();
  if (gwH2c.exitCode === null) {
    gwH2c.kill();
    await once(gwH2c, 'exit');
  }
  if (gwTls.exitCode === null) {
    gwTls.kill();
    await once(gwTls, 'exit');
  }
  backend.close();
  fs.rmSync(tmpDir, {recursive: true, force: true});
}
