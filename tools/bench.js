// H2 rotates sessions after 64 requests to stay below the stream limit.
const http = require('http'),
    h2 = require('http2'),
    now = () => performance.now()
async function test(proto, k, c) {
    const port = proto == 'direct' ? 52232 : 52231,
        host = '127.0.0.1',
        path = (proto == 'proxy' ? '/proxy' : '') + '/' + k + '.txt'
    let s = null,
        agent = new http.Agent({
            keepAlive: true,
            maxSockets: c
        })

    function get() {
        return new Promise(resolve => {
            function read(r) {
                let n = 0;
                r.on('data', d => n += d.length);
                r.on('end', () => {
                    if (n != k * 1024 || (!s && r.statusCode != 200)) throw Error(path + ' ' + n + ' ' + r.statusCode);
                    resolve()
                })
            }
            if (s) {
                let r = s.request({
                    ':path': path
                });
                r.on('response', x => {
                    if (x[':status'] != 200) throw Error(JSON.stringify(x))
                });
                read(r);
                r.end()
            } else http.get({
                host,
                port,
                path,
                agent
            }, read)
        })
    }
    async function run(ms) {
        let start = now(),
            arr = []
        if (proto == 'h2') {
            do {
                s = h2.connect('http://' + host + ':' + port)
                await new Promise(resolve => s.once('remoteSettings', resolve))
                await Promise.all(Array.from({
                    length: c
                }, async () => {
                    for (let j = 0; j < 64 / c; j++) {
                        let x = now();
                        await get();
                        arr.push(now() - x)
                    }
                }))
                s.close()
            } while (now() - start < ms)
        } else await Promise.all(Array.from({
            length: c
        }, async () => {
            do {
                let x = now();
                await get();
                arr.push(now() - x)
            } while (now() - start < ms)
        }))
        let rate = 1000 * arr.length / (now() - start);
        arr.sort((x, y) => x - y)
        return [rate, arr.reduce((a, b) => a + b) / arr.length, arr[Math.ceil(.99 * arr.length) - 1], arr.length]
    }
    await run(300)
    for (let i = 0; i < 3; i++) console.log(JSON.stringify([proto, k, c, ...await run(1500)]))
    agent.destroy();
}
(async () => {
    for (let p of process.argv.slice(2)) await test(p, 1, p == 'h1' ? 16 : p == 'h2' ? 64 : 1)
})()
