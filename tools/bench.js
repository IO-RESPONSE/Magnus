// H2 rotates sessions after 64 requests to stay below the stream limit.
const http = require('http'),
    h2 = require('http2'),
    now = () => performance.now()
// Linux main-thread runtime and runnable wait, in microseconds.
function clocks() {
    return [process.pid, ...process.argv.slice(3)].flatMap(pid =>
        require('fs').readFileSync('/proc/' + pid + '/schedstat', 'utf8')
            .trim().split(/\s+/).slice(0, 2).map(x => Number(x) / 1000))
}

async function test(proto, k, c, streams = 64, round = 0) {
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
        const before = round && clocks()
        let setup = 0, active = 0, sessions = 0
        let start = now(),
            arr = []
        if (proto == 'h2') {
            do {
                const opened = round && now()
                s = h2.connect('http://' + host + ':' + port)
                await new Promise(resolve => s.once('remoteSettings', resolve))
                const ready = round && now()
                await Promise.all(Array.from({
                    length: c
                }, async () => {
                    for (let j = 0; j < streams / c; j++) {
                        let x = now();
                        await get();
                        arr.push(now() - x)
                    }
                }))
                if (round) {
                    sessions++
                    setup += ready - opened
                    active += now() - ready
                }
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
        const elapsed = now() - start
        let rate = 1000 * arr.length / elapsed
        if (round && ms > 300) {
            const n = arr.length
            const [client, clientWait, front, frontWait, back, backWait] =
                clocks().map((x, i) => (x - before[i]) / n)
            console.log(JSON.stringify({...(process.env.BENCH_PAIR ? {variant: process.env.BENCH_PAIR} : {}),
                round, proto, c, n, rate, client, clientWait,
                front, frontWait, back, backWait, wall: elapsed * 1000 / n,
                ...(sessions ? {sessions, streams, setup: setup * 1000 / sessions,
                    active: active * 1000 / n} : {})}))
        }
        arr.sort((x, y) => x - y)
        return [rate, arr.reduce((a, b) => a + b) / arr.length, arr[Math.ceil(.99 * arr.length) - 1], arr.length]
    }
    await run(300)
    if (round) await run(1500)
    else for (let i = 0; i < 3; i++) console.log(JSON.stringify([proto, k, c, ...await run(1500)]))
    agent.destroy();
}
(async () => {
    if (process.argv[2] == 'split') {
        // Hold concurrency fixed below the 100 new streams/s connection cap.
        const cases = [['h2', 16, 16], ['h2', 16, 32], ['h2', 16, 64],
            ['h2', 16, 96], ['h2', 64, 64], ['direct', 1], ['proxy', 1]]
        if (process.env.BENCH_PAIR) cases.splice(0, cases.length, ["h1",16], ["h2",16,64], ["direct",1], ["proxy",1])
        for (let round = 1; round <= (process.env.BENCH_PAIR ? 1 : 4); round++) {
            for (const [proto, c, streams] of cases)
                await test(proto, 1, c, streams, round)
            cases.reverse()
        }
        return
    }
    for (let p of process.argv.slice(2)) await test(p, 1, p == 'h1' ? 16 : p == 'h2' ? 64 : 1)
})()
