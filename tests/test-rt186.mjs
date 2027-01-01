import net from 'node:net';
import http2 from 'node:http2';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';

const host = '127.0.0.1';
const listener = net.createServer().listen(0, host);
await once(listener, 'listening');
const {port} = listener.address();
await new Promise(resolve => listener.close(resolve));
const hits = [];
const origin = net.createServer(sock => {
    let data = '';
    sock.setTimeout(4000, () => sock.destroy());
    sock.on('data', chunk => {
        data += chunk.toString('latin1');
        if (!data.includes('\r\n\r\n')) return;
        // Exclude the gateway's periodic health probe.
        if (data.includes(' /echo ')) hits.push(
            data.match(/^max-forwards: (.*)$/mi)?.[1] ?? null);
        sock.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    });
}).listen(0, host);
await once(origin, 'listening');
const server = spawn('build/magnus', ['--root', process.cwd() + '/tests', '--port', String(port), '--upstream',
    host + ':' + origin.address().port], {stdio:'inherit'});
const exited = once(server, 'exit');

async function h1(method, path, hops, version = '1.1', options = ['close']) {
    const sock = net.connect(port, host);
    sock.setTimeout(3000, () => sock.destroy(new Error('missing EOF')));
    try {
        const fields = options.map(value => 'Connection: ' + value);
        if (hops !== undefined) {
            for (const value of [hops].flat()) fields.push('Max-Forwards: ' + value);
        }
        sock.write(`${method} ${path} HTTP/${version}\r\nHost: localhost\r\n${fields.join('\r\n')}\r\n\r\n`);
        let data = '';
        for await (const chunk of sock) {
            data += chunk.toString('latin1');
            if (/^connection: keep-alive$/mi.test(data)) break;
        }
        return [+data.split(' ')[1], data.match(/^allow: (.*)$/mi)?.[1],
            data.match(/^connection: (.*)$/mi)?.[1]];
    } finally {
        sock.destroy();
    }
}

async function h2(method, path, hops) {
    const client = http2.connect(`http://${host}:${port}`);
    client.setTimeout(3000, () => client.destroy());
    try {
        await once(client, 'connect');
        const headers = {':method':method, ':path':path};
        if (hops !== undefined) headers['max-forwards'] = hops;
        const stream = client.request(headers, {endStream:true});
        stream.setTimeout(3000, () => stream.destroy(new Error('missing H2 response')));
        try {
            const [res] = await once(stream, 'response');
            return [res[':status'], res.allow];
        } catch (err) {
            // nghttp2 may reject invalid asterisk forms before dispatch.
            if (err.code === 'ERR_HTTP2_STREAM_ERROR'
                && stream.rstCode === http2.constants.NGHTTP2_PROTOCOL_ERROR
                && ((method === 'GET' && path === '*') || path === '*?x'))
                return ['PROTOCOL_ERROR'];
            throw err;
        }
    } finally {
        client.destroy();
    }
}

try {
    for (let i = 0; i < 100; i++) {
        try {
            await once(net.connect(port, host).end(), 'connect');
            break;
        } catch (err) {
            if (err.code !== 'ECONNREFUSED' || i === 99) throw err;
            await delay(30);
        }
    }
    const allow = 'GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS';
    const actual = [], expected = [];
    for (const path of ['/test-rt186.mjs', '/proxy/echo']) {
        for (const options of [['close', 'Keep-Alive'], ['keep-alive', 'close'],
                               ['keep-alive, close']]) {
            const [code, , connection] = await h1('GET', path, undefined, '1.0', options);
            actual.push([path, options, code, connection]);
            expected.push([path, options, 200, 'close']);
        }
    }
    for (const request of [h1, h2]) {
        for (const [method, path, hops, code, methods, received] of [
            ['OPTIONS', '*', undefined, 200, allow, []],
            ['GET', '*', undefined, 400, undefined, []],
            ['OPTIONS', '*?x', undefined, 400, undefined, []],
            ['OPTIONS', '/proxy/echo', '0', 200, allow, []],
            ['OPTIONS', '/proxy/echo', '1', 200, undefined, ['0']],
            ['OPTIONS', '/proxy/echo', '010', 200, undefined, ['9']],
            ['OPTIONS', '/proxy/echo', undefined, 200, undefined, [null]],
            ['OPTIONS', '/proxy/echo', '-1', 400, undefined, []],
            ...(request === h1 ? [['OPTIONS', '/proxy/echo', ['0', '1'], 400, undefined, []]] : []),
            ['OPTIONS', '/proxy/echo', '0'.repeat(200) + '2', 200, undefined, ['1']],
            ['GET', '/proxy/echo', '1', 200, undefined, ['1']],
        ]) {
            hits.length = 0;
            const [status, value] = await request(method, path, hops);
            if (status === 'PROTOCOL_ERROR') {
                assert.equal(code, 400);
                assert.deepEqual(hits, []);
                continue;
            }
            const label = [request.name, method, path, hops];
            actual.push([...label, status, value, [...hits]]);
            expected.push([...label, code, methods, received]);
        }
    }
    actual.forEach((row, i) => {
        if (JSON.stringify(row) !== JSON.stringify(expected[i])) console.error(row);
    });
    assert.deepEqual(actual, expected);
    console.log('RT-186 passed');
} finally {
    if (server.exitCode === null) server.kill();
    origin.close();
    await exited;
}
