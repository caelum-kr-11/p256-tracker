// Weekly P-256 CA scan of the Tranco top 10,000. Writes data/<date>.csv and appends a row to history.csv.
import tls from 'node:tls';
import dns from 'node:dns';
import { X509Certificate, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, appendFileSync, existsSync, mkdirSync } from 'node:fs';

const [,, listFile] = process.argv;
const { keys, generated } = await (await fetch('https://caelum-kr-11.github.io/p256/p256-cas.json')).json();
const hosts = readFileSync(listFile, 'utf8').split('\n').filter(Boolean).slice(0, 10000);
const spki = (c) => createHash('sha256').update(new X509Certificate(c.raw).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
// Query public resolvers directly (c-ares): the CI runner's system resolver drops lookups under load.
const resolver = new dns.Resolver({ timeout: 3000, tries: 2 });
resolver.setServers(['1.1.1.1', '8.8.8.8']);
const lookup = (h, o, cb) => resolver.resolve4(h, (e, a) => e || !a?.length ? cb(e ?? Object.assign(new Error('ENOTFOUND ' + h), { code: 'ENOTFOUND' })) : o.all ? cb(null, a.map((address) => ({ address, family: 4 }))) : cb(null, a[0], 4));
const probe = (host) => new Promise((res) => {
  const s = tls.connect({ host, port: 443, servername: host, lookup, rejectUnauthorized: false, timeout: 8000, ALPNProtocols: ['h2', 'http/1.1'] }, () => {
    const leaf = s.getPeerCertificate(true); const ca = leaf.issuerCertificate; s.destroy();
    if (!ca?.raw || ca.fingerprint256 === leaf.fingerprint256) return res({ host, v: 'nochain' });
    const e = keys[spki(ca).slice(0, 32)];
    res({ host, v: !e ? 'unknown' : e.v === 'self' || e.v === 'all' ? 'p256' : e.v === 'some' ? 'alt' : 'ok', ca: ca.subject?.CN ?? '', org: ca.subject?.O ?? '', exp: new Date(leaf.valid_to).toISOString().slice(0, 10) });
  });
  s.on('timeout', () => { s.destroy(); res({ host, v: 'error' }); });
  s.on('error', () => res({ host, v: 'error' }));
});
const out = []; let i = 0;
async function worker() { while (i < hosts.length) { const n = i++; const h = hosts[n]; let r = await probe(h); if (r.v === 'error') { const w = await probe('www.' + h); if (w.v !== 'error') r = { ...w, host: h }; } out.push({ rank: n + 1, ...r }); } }
await Promise.all(Array.from({ length: 32 }, worker));
const failed = out.filter((r) => r.v === 'error');
console.log(`first pass: ${failed.length} errors`);
// Retry failures once: transient errors on CI runners are common.
let j = 0;
await Promise.all(Array.from({ length: 32 }, async () => { while (j < failed.length) { const r = failed[j++]; const w = await probe(r.host); if (w.v !== 'error') Object.assign(r, w, { host: r.host }); } }));
out.sort((a, b) => a.rank - b.rank);

const day = new Date().toISOString().slice(0, 10);
const ok = out.filter((r) => !['error', 'nochain'].includes(r.v));
const p = ok.filter((r) => r.v === 'p256');
const top = (n) => [ok.filter((r) => r.rank <= n).length, p.filter((r) => r.rank <= n).length];
const [r100, p100] = top(100), [r1k, p1k] = top(1000);
const gts = p.filter((r) => r.org === 'Google Trust Services').length;
const late = p.filter((r) => r.exp >= '2027-03-15').length;
mkdirSync('data', { recursive: true });
const q = (s) => `"${String(s ?? '').replace(/"/g, '""')}"`;
writeFileSync(`data/${day}.csv`, 'rank,domain,verdict,issuing_ca,ca_org,leaf_expires\n' + ok.map((r) => [r.rank, r.host, r.v, q(r.ca), q(r.org), r.exp].join(',')).join('\n') + '\n');
if (!existsSync('history.csv')) writeFileSync('history.csv', 'date,reachable,p256,pct,top100_reachable,top100_p256,top1k_reachable,top1k_p256,gts,valid_past_deadline,ca_list\n');
const prev = readFileSync('history.csv', 'utf8').trim().split('\n').filter((l) => !l.startsWith(day + ','));
if (prev.length > 1 && ok.length < 0.8 * +prev.at(-1).split(',')[1]) { console.error(`only ${ok.length} reachable, previous ${prev.at(-1).split(',')[1]}: not recording`); process.exit(1); }
writeFileSync('history.csv', prev.join('\n') + '\n');
appendFileSync('history.csv', [day, ok.length, p.length, (100 * p.length / ok.length).toFixed(1), r100, p100, r1k, p1k, gts, late, generated].join(',') + '\n');
console.log(`${day}: ${p.length}/${ok.length} (${(100 * p.length / ok.length).toFixed(1)}%), GTS ${gts}, valid past deadline ${late}`);
