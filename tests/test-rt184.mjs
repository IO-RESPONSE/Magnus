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
        if (!data.startsWith('GET / HTTP/')) hits.push(data.split(' ')[1]);
        sock.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    });
}).listen(0, host);
await once(origin, 'listening');
const server = spawn('build/magnus', ['--port', String(port), '--upstream',
    host + ':' + origin.address().port, '--route', 'path_prefix=/; action=proxy'], {stdio:'inherit'});
const exited = once(server, 'exit');

async function h1(method, target) {
    const sock = net.connect(port, host);
    sock.setTimeout(4000, () => sock.destroy(new Error('H1 timeout')));
    try {
        sock.write(`${method} ${target} HTTP/1.1\r\nHost: example.org:443\r\nConnection: close\r\n\r\n`);
        let data = '';
        for await (const chunk of sock) data += chunk.toString('latin1');
        return [+data.split(' ')[1], ...Array.from(data.matchAll(/^allow: (.*)$/gmi), m => m[1])];
    } finally {
        sock.destroy();
    }
}

async function h2(method, target) {
    const client = http2.connect(`http://${host}:${port}`);
    client.setTimeout(4000, () => client.destroy(new Error('H2 timeout')));
    try {
        await once(client, 'connect');
        const headers = {':method':method, ':authority':target};
        if (method !== 'CONNECT') {
            headers[':authority'] = 'example.org';
            headers[':path'] = Buffer.from(target).toString('latin1');
        }
        const stream = client.request(headers, {endStream:true});
        const [res] = await once(stream, 'response').catch(err => {
            // nghttp2 can reject raw spaces before Magnus sees :path.
            if (target.includes(' ') && err.code === 'ERR_HTTP2_STREAM_ERROR'
                && stream.rstCode === http2.constants.NGHTTP2_PROTOCOL_ERROR) {
                return [{':status': 'PROTOCOL_ERROR'}];
            }
            throw err;
        });
        return [res[':status'], ...('allow' in res ? [res.allow] : [])];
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
    let failures = 0;
    for (const request of [h1, h2]) {
        for (const [method, target, code] of [
            ['CONNECT', 'example.org:443', 405],
            ['CONNECT', '[::1]:443', 405],
            ['CONNECT', 'example.org', 400],
            ...(request === h1 ? [['CONNECT', '/healthz', 405]] : []),
            ['GET', '/echo?q=a b', 400],
            ['GET', '/echo?q=한글', 400],
            ['GET', '/echo?q=<x>', 400],
            ['GET', '/echo?q=%20%ED%95%9C', 200],
        ]) {
            const result = await request(method, target);
            const expected = code === 405 ? [405, 'GET, HEAD'] : [code];
            console.log(request.name, method, target, result);
            if (request === h2 && target.includes(' ') && result[0] === 'PROTOCOL_ERROR') continue;
            if (JSON.stringify(result) !== JSON.stringify(expected)) failures++;
        }
    }
    console.log('origin', hits);
    assert.deepEqual(hits, Array(2).fill('/echo?q=%20%ED%95%9C'));
    assert.equal(failures, 0);
} finally {
    if (server.exitCode === null) server.kill();
    origin.close();
    await exited;
}
