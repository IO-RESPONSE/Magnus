import assert from 'node:assert/strict';
import {once} from 'node:events';

export async function checkMedia(client, path, calls) {
  const failures = [];
  for (const [type, valid = false, timeout = '2S'] of [
    ['application/grpc-web'], ['application/grpc-web+proto'],
    ['application/grpc-web-text'], ['application/grpc-web-text+proto'],
    ['application/grpc-web; charset=utf-8'], ['application/grpc', true],
    ['application/grpcfoo'], ['application/grpc+'], ['text/plain'],
    [undefined], ['text/plain', false, 'bad'],
    ['application/grpc+proto', true], ['Application/GRPC+json', true],
    ['application/grpc; charset=utf-8', true]
  ]) {
    const before = calls();
    const req = client.request({':method':'POST', ':path':path, te:'trailers',
      'grpc-timeout':timeout, ...(type ? {'content-type':type} : {})});
    let status, grpc;
    req.on('response', h => { status = h[':status']; grpc = h['grpc-status']; });
    req.on('trailers', h => { grpc = h['grpc-status'] ?? grpc; });
    req.setTimeout(4000, () => req.destroy(new Error('media check stalled')));
    req.resume();
    req.end(type?.includes('web-text') ? 'AAAAAAVoZWxsbw==' : Buffer.from([0,0,0,0,1,65]));
    await once(req,'end');
    const count = calls() - before;
    console.log(type, timeout, status, grpc, count);
    if (status !== (valid ? 200 : 415) || grpc !== (valid ? '0' : undefined)
        || count !== Number(valid)) failures.push(type);
  }
  assert.deepEqual(failures, []);
}
