// hayatımda gördüğüm en boktan kod amk fazla vds diye kurtarıyolar gencler vallaha yarıldım gökalple aq her neyse kullanmayın kullandırtmayın 
import http2 from 'http2';
import https from 'https';
import WebSocket from 'ws';
import fs from 'fs';

const config = JSON.parse(fs.readFileSync('config.json')); // yav ben10 code v2 aq
const LISTENER_TOKEN = config.listener_token; // patlatmaaa
const PATCHERS = config.patchers; // bayma ya

const DISCORD_HOST = 'canary.discord.com';
const SESSION_COUNT = 22;
const MFA_REFRESH_INTERVAL = 240_000;
const MFA_RETRY_INTERVAL = 5_000; // yapma ya pic

const IDENTIFY_PAYLOAD = JSON.stringify({ op: 2, d: { token: LISTENER_TOKEN, intents: 1, properties: { os: 'Windows', browser: 'Slow Vanity Dev' } } });
const HEARTBEAT_PAYLOAD = '{"op":1,"d":null}';
const MFA_TRIGGER_BODY = '{"code":"shy&gokalp"}';

const MFA_BASE_HEADERS = {
    'User-Agent': 'Chrome/124',
    'X-Super-Properties': 'eyJicm93c2VyIjoiQ2hyb21lIiwiYnJvd3Nlcl91c2VyX2FnZW50IjoiQ2hyb21lIiwiY2xpZW50X2J1aWxkX251bWJlciI6MzU1NjI0fQ==',
    'X-Discord-Timezone': 'Europe/Istanbul',
    'X-Discord-Locale': 'en-US',
    'X-Debug-Options': 'bugReporterEnabled',
    'Content-Type': 'application/json',
};

const MFA_TLS_OPTS = {
    rejectUnauthorized: false,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
    sessionTimeout: 300,
};

const snipeHeaders = PATCHERS.map(p => ({
    ':method': 'PATCH',
    ':path': `/api/v10/guilds/${p.guild_id}/vanity-url`,
    ':authority': DISCORD_HOST,
    ':scheme': 'https',
    'authorization': p.token,
    'content-type': 'application/json',
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36',
    'x-super-properties': 'eyJicm93c2VyIjoiQ2hyb21lIiwiYnJvd3Nlcl91c2VyX2FnZW50IjoiTW96aWxsYS81LjAgKFdpbmRvd3MgTlQgMTAuMDsgV2luNjQ7IHg2NCkgQXBwbGVXZWJLaXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzEzMi4wLjAuMCBTYWZhcmkvNTM3LjM2Iiwib3NfdmVyc2lvbiI6IjEwIn0=',
})); // super prop allaha kadar uzanıyor maşallllllahhh

const vanityPayloads = new Map();
const patcherMfa = new Array(PATCHERS.length).fill('');
const patcherSessions = PATCHERS.map(() => []); // yapma ya pic
let gatewayWs = null;
let heartbeatInterval = null;
let sniped = false;

function mfaRequest(method, path, token, body) {
    return new Promise((resolve, reject) => {
        const req = https.request({
            hostname: DISCORD_HOST,
            path,
            method,
            headers: {
                ...MFA_BASE_HEADERS,
                'Authorization': token,
                'Content-Length': Buffer.byteLength(body).toString(),
            },
            ...MFA_TLS_OPTS,
        }, (res) => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
        });
        req.on('error', reject);
        req.end(body);
    });
}

async function refreshMfaForPatcher(patcherIndex) {
    const patcher = PATCHERS[patcherIndex];
    try {
        const res = await mfaRequest('PATCH', '/api/v7/guilds/0/vanity-url', patcher.token, MFA_TRIGGER_BODY); 
        if (res.status !== 401) return null;
        const ticket = JSON.parse(res.body)?.mfa?.ticket;
        if (!ticket) return null;

        const mfaBody = '{"ticket":"' + ticket + '","mfa_type":"password","data":"' + patcher.password + '"}';
        const mfaRes = await mfaRequest('POST', '/api/v7/mfa/finish', patcher.token, mfaBody); /
        if (mfaRes.status === 200) {
            const data = JSON.parse(mfaRes.body);
            if (data.token) {
                patcherMfa[patcherIndex] = data.token;
                const now = new Date().toTimeString().slice(0, 8);
                console.log(`[MFA Patcher ${patcherIndex + 1} - ${now}] ${data.token.slice(0, 8)}...${data.token.slice(-8)}`);
                return data.token;
            }
        }
    } catch (e) {
        console.log(`[MFA Patcher ${patcherIndex + 1}] Hata: ${e.message}`);
    }
    return null;
}

async function startMfaLoop(patcherIndex) {
    while (!sniped) {
        try {
            const token = await refreshMfaForPatcher(patcherIndex);
            await new Promise(r => setTimeout(r, token ? MFA_REFRESH_INTERVAL : MFA_RETRY_INTERVAL));
        } catch {
            await new Promise(r => setTimeout(r, MFA_RETRY_INTERVAL));
        }
    }
}

function sendSnipe(code) {
    if (sniped) return;
    sniped = true;
    const body = '{"code":"' + code + '"}';

    for (let p = 0; p < PATCHERS.length; p++) {
        const sessions = patcherSessions[p];
        const headers = { ...snipeHeaders[p], 'content-length': body.length };
        if (patcherMfa[p]) headers['x-discord-mfa-authorization'] = patcherMfa[p];

        for (const session of sessions) {
            if (!session || session.destroyed || session.closed) continue;
            try {
                const req = session.request(headers);
                let res = '';
                req.on('data', chunk => res += chunk);
                req.on('end', () => console.log(`[Patcher ${p + 1} -> ${PATCHERS[p].guild_id}]`, JSON.parse(res)));
                req.on('error', () => { });
                req.end(body);
            } catch { }
        }
    }
}

function createH2Session(patcherIndex, sessionIndex) {
    const sessions = patcherSessions[patcherIndex];
    const session = http2.connect(`https://${DISCORD_HOST}`, { settings: { enablePush: false } });
    session.on('connect', () => { sessions[sessionIndex] = session; });
    let reconnected = false;
    const cleanupAndReconnect = () => {
        if (sessions[sessionIndex] === session) sessions[sessionIndex] = null;
        if (!session.destroyed) session.destroy();
        if (!reconnected && !sniped) { reconnected = true; setTimeout(() => createH2Session(patcherIndex, sessionIndex), 100); }
    };
    session.on('close', cleanupAndReconnect);
    session.on('error', cleanupAndReconnect);
}

for (let p = 0; p < PATCHERS.length; p++) {
    for (let i = 0; i < SESSION_COUNT; i++) createH2Session(p, i);
    startMfaLoop(p);
    console.log(`Patcher ${p + 1} (guild: ${PATCHERS[p].guild_id}) -> ${SESSION_COUNT} session + MFA`);
}

function startGatewayConnection() {
    const ws = new WebSocket('wss://gateway.discord.gg/?v=10&encoding=json', { skipUTF8Validation: true, perMessageDeflate: false });
    gatewayWs = ws;

    ws.on('open', () => { if (ws._socket) { ws._socket.setNoDelay(true); ws._socket.setTimeout(0); } });

    ws.on('message', (data) => {
        if (sniped) return;
        const message = JSON.parse(data);

        if (message.t === 'GUILD_UPDATE') {
            const c = vanityPayloads.get(message.d?.id);
            if (c && c.boosts >= 14 && message.d?.premium_subscription_count < 14) sendSnipe(c.code); // sağlam method wow JIWEIJQASDIJWESDFGIJ
        } else if (message.t === 'READY') {
            vanityPayloads.clear();
            for (const g of message.d.guilds || []) {
                if (g.vanity_url_code) {
                    const boosts = g.premium_subscription_count || 0;
                    vanityPayloads.set(g.id, { code: g.vanity_url_code, boosts });
                    console.log(`{"swid":"\x1b[90m${g.id}\x1b[0m", "swcode":"\x1b[31m${g.vanity_url_code}\x1b[0m", "boosts": ${boosts}}`); // colorcanlar sizi gidi
                }
            }
        } else if (message.op === 10) {
            console.log("atla arabaya fistik"); // WJISDGIJERDIJFGBIJSRETHFGWIJBEIJSDRTFGIHNERJIDTFGHBIJNJRDISTFGBNIJ
            ws.send(IDENTIFY_PAYLOAD);
            heartbeatInterval = setInterval(() => ws.send(HEARTBEAT_PAYLOAD), message.d.heartbeat_interval);
        } else if (message.op === 7) {
            ws.terminate();
        }
    });

    ws.on('close', () => {
        clearInterval(heartbeatInterval);
        if (!sniped) setTimeout(startGatewayConnection, 100);
    });
    ws.on('error', () => ws.terminate());
}

const noop = () => { };

setInterval(() => {
    for (const sessions of patcherSessions) {
        for (const client of sessions) {
            if (client && !client.destroyed && !client.closed) {
                try {
                    const req = client.request({ ':method': 'OPTIONS', ':path': '/', 'connection': 'keep-alive' });
                    req.on('error', noop);
                    req.end();
                } catch { }
            }
        }
    }
}, 5000);

startGatewayConnection();
// gencler böle kod kullanmayın bok oldugunu anlıosunuzdur discord.gg/vanityzone gelin satın alın daha iyisini verek aq