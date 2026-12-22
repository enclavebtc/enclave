// node timelock/status.mjs [your own Ethereum RPC url]
// Prints who may change the enclave's code, which releases are allowed, and every waiting change.
import {readFileSync} from 'node:fs';
import {read, RPCS, TIMELOCK, TEAM} from './watch.js';
const s = await read(process.argv[2] ? [process.argv[2]] : RPCS);
const current = JSON.parse(readFileSync(new URL('../release/13/values.json', import.meta.url)));
let bad = 0;
const line = (ok, text) => { if (!ok) bad++; console.log((ok ? 'ok    ' : 'CHECK ') + text); };
const open = s.changes.filter((c) => c.state === 'waiting' || c.state === 'ready to run');
console.log(`Ethereum block ${s.block}, ${new Date(s.time * 1000).toISOString()}\n`);
line(s.owner === TIMELOCK, `the app contract belongs to the timelock (${s.owner})`);
line(s.delayDays >= 30, `every change waits ${s.delayDays} days`);
line(s.admins.every((a) => a === TIMELOCK), 'nobody can hand out roles except the timelock itself');
line(s.proposers.length === 1 && s.proposers[0] === TEAM, `may propose: ${s.proposers.join(', ')}`);
const now = s.releases.filter((r) => r.allowed).map((r) => r.hash.slice(2));
line(now.length === 1 && now[0] === current.compose_hash, `allowed release: ${now.join(', ')}`);
line(open.length === 0, `changes waiting: ${open.length}`);
for (const c of open) for (const k of c.calls) console.log(`      ${c.state}, can run from ${new Date(c.readyAt * 1000).toISOString()}: ${k.what} ${k.hash ?? ''}\n      ${k.target} ${k.data}`);
console.log('\nAll changes ever proposed:');
for (const c of s.changes) console.log(`  block ${c.block}, ${c.state}: ${c.calls.map((k) => k.what).join('; ')}`);
process.exit(bad ? 1 : 0);
