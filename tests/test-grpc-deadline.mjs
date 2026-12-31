import http2 from 'node:http2';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';

const cases = [
  ...[100, 200, 500].map(ms => [ms+'m', '4', ms]),
  ['100000u','4',100], ['50000000n','4',50],
  ['0m','4',0], ['-5S','3',0], ['bad','3',0], ['+1S','3',0],
  ['123456789m','3',0], ['1x','3',0],
  ...[[400,13],[401,16],[403,7],[404,12],[429,14],[502,14],[503,14],
      [504,14],[500,2],[200,2]].map(([http,code]) => [null,String(code),null,http]),
  ...['xyz','17','-1','01','1234567890123456'].map(v => [null,'2',null,200,v]),
  [null,'16',null,503,'16'], ['2S','0',null,200,'0']
];
let calls = 0;
const backend = http2.createServer();
backend.on('stream', async (stream, headers) => {
  stream.on('error', () => {}); // deadline cancellation
  calls++;
  const [timeout,,,http=200,status] = cases[Number(headers[':path'].slice(1))];
  if (timeout && timeout !== '2S') await delay(1600);
  if (stream.destroyed || stream.closed) return;
  stream.respond({':status':http,'content-type':'application/grpc'}, {waitForTrailers:true});
  stream.on('wantTrailers', () => stream.sendTrailers({
    'x-result':'done', ...(status === undefined ? {} : {'grpc-status':status})
  }));
  stream.end(Buffer.from([0,0,0,0,1,65]));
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
const gateway = spawn('./build/magnus',['--port',addr.split(':')[1],
  '--grpc-upstream',upstream,'--route','path_prefix=/; action=grpc'],{stdio:'inherit'});
let client;
const failures = [];
try {
  for (let attempt=0; attempt<100; attempt++) {
    client = http2.connect('http://'+addr);
    try { await once(client,'connect'); break; }
    catch (err) { if (err.code !== 'ECONNREFUSED') throw err; await delay(25); }
  }
  for (const [i,[timeout,expected,ms,http,status]] of cases.entries()) {
    const before = calls;
    const start = performance.now();
    const req = client.request({':method':'POST',':path':'/'+i,'te':'trailers',
      'content-type':'application/grpc', ...(timeout ? {'grpc-timeout':timeout} : {})});
    let code, result, body = '';
    function capture(h) {
      code = h['grpc-status'] ?? code;
      result = h['x-result'] ?? result;
    }
    req.on('response',capture).on('trailers',capture).on('data',chunk => body += chunk);
    req.setTimeout(4000, () => req.destroy(new Error('RPC stalled')));
    req.end();
    await once(req,'end');
    const elapsed = Math.round(performance.now()-start);
    console.log(timeout ?? [http,status], code, elapsed, calls-before);
    if (code !== expected || (ms !== null && (elapsed < ms-10 || elapsed > ms+200))
        || (ms === 0 && calls !== before)
        || (ms === null && (result !== 'done' || body !== '\0\0\0\0\x01A')))
      failures.push(i);
  }
  assert.deepEqual(failures,[]);
} finally {
  client?.destroy();
  if (gateway.kill()) await once(gateway,'exit');
  backend.close();
}
