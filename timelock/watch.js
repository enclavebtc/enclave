// Reads from Ethereum who may change the enclave's code, and every change that is waiting.
// Read only, no library, no wallet. Runs in the browser and in node.
export const APP = '0x337eeede6475c8bb5a77ab35c35d9f9f48401d79';      // app contract, created in block 26685162
export const TIMELOCK = '0xce8bc2b2b8fb465b9d373181626e33d9841f89e5'; // its owner
export const TEAM = '0x9c1b42a4468da3b682bfa39a3649880276d65a72';     // may propose and cancel, nothing else
export const FROM_BLOCK = 26685162;
// Public servers; the next one is asked when one refuses. Put your own node first if you have one.
export const RPCS = ['https://ethereum-rpc.publicnode.com', 'https://rpc.mevblocker.io'];

const CHUNK = 9000; // blocks per log query, the most these servers allow
const TOPIC = {
  scheduled: '0x4cf4410cc57040e44862ef0f45f3dd5a5e02db8eb8add648d4b0e236f1d07dca',
  added: '0xfecb34306dd9d8b785b54d65489d06afc8822a0893ddacedff40c50a4942d0af',
  removed: '0x755b79bd4b0eeab344d032284a99003b2ddc018b646752ac72d681593a6e8947',
};
const ROLE = {
  admin: '0'.repeat(64),
  proposer: 'b09aa5aeb3702cfd50b6b62bc4532604938f21248a27a1d5ca736082b6819cc1',
  canceller: 'fd643c72710c63c0180259aba6b2d05451e3591a24e58b62239378085726f783',
};
const GRANTED = '0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d';
const word = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const asAddr = (w) => '0x' + w.slice(-40);

async function rpc(method, params, urls = RPCS) {
  let last;
  for (const u of urls) {
    try {
      const r = await fetch(u, {method: 'POST', headers: {'content-type': 'application/json'},
        body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}), signal: AbortSignal.timeout(12000)});
      const j = await r.json();
      if (j.error || j.result === undefined) throw new Error(j.error?.message || 'no answer');
      return j.result;
    } catch (e) { last = e; }
  }
  throw new Error('no Ethereum server answered: ' + (last?.message || last));
}
const call = (to, data, urls) => rpc('eth_call', [{to, data}, 'latest'], urls);

async function logs(address, topics, to, urls) {
  const ranges = [];
  for (let b = FROM_BLOCK; b <= to; b += CHUNK) ranges.push([b, Math.min(to, b + CHUNK - 1)]);
  const out = new Array(ranges.length);
  let next = 0;
  await Promise.all([0, 1, 2, 3].map(async () => {
    while (next < ranges.length) {
      const i = next++, [a, z] = ranges[i];
      out[i] = await rpc('eth_getLogs', [{address, topics: [topics], fromBlock: '0x' + a.toString(16), toBlock: '0x' + z.toString(16)}], urls);
    }
  }));
  return out.flat();
}

// What a waiting call would do, in words. Anything not known here is shown as raw data.
export function describe(target, data) {
  const sel = data.slice(2, 10), arg = data.slice(10);
  if (target === APP && sel === '81c0da5a') return {what: 'allow a new release', hash: '0x' + arg.slice(64, 128)};
  if (target === APP && sel === 'c7e35ec4') return {what: 'remove a release', hash: '0x' + arg.slice(64, 128)};
  if (target === APP && sel === 'f2fde38b') return {what: 'move the app contract to another owner'};
  if (target === APP && sel === '79ba5097') return {what: 'take over the app contract'};
  if (target === APP && sel === '4f1ef286') return {what: 'replace the app contract itself'};
  if (target === TIMELOCK && sel === '64d62353') return {what: `change the delay to ${Number(BigInt('0x' + arg.slice(0, 64))) / 86400} days`};
  return {what: 'another call, read its data before it runs'};
}

// Everything at once. Throws when Ethereum cannot be read: never report "nothing waiting" on an error.
export async function read(urls = RPCS) {
  const head = Number(await rpc('eth_blockNumber', [], urls));
  const [owner, delay, sched, rel, granted, block] = await Promise.all([
    call(APP, '0x8da5cb5b', urls), call(TIMELOCK, '0xf27a0c92', urls),
    logs(TIMELOCK, [TOPIC.scheduled], head, urls), logs(APP, [TOPIC.added, TOPIC.removed], head, urls),
    logs(TIMELOCK, [GRANTED], head, urls), rpc('eth_getBlockByNumber', ['0x' + head.toString(16), false], urls),
  ]);
  const role = async (r, who) => BigInt(await call(TIMELOCK, '0x91d14854' + r + word(who), urls)) === 1n;
  // everyone who was ever given a role that can propose, cancel or hand out roles, and still has it
  const holders = async (r) => {
    const who = [...new Set(granted.filter((l) => l.topics[1].slice(2) === r).map((l) => asAddr(l.topics[2])))];
    const has = await Promise.all(who.map((w) => role(r, w)));
    return who.filter((_, i) => has[i]);
  };
  const [admins, proposers, cancellers] = await Promise.all([holders(ROLE.admin), holders(ROLE.proposer), holders(ROLE.canceller)]);
  const hashes = [...new Set(rel.map((l) => '0x' + l.data.slice(2, 66)))];
  const allowed = await Promise.all(hashes.map(async (h) => BigInt(await call(APP, '0x2f6622e5' + h.slice(2), urls)) === 1n));
  const now = Number(block.timestamp);
  const ops = new Map();
  for (const l of sched) {
    const id = l.topics[1], d = l.data.slice(2), target = asAddr(d.slice(0, 64));
    const at = Number(BigInt('0x' + d.slice(128, 192))) * 2, len = Number(BigInt('0x' + d.slice(at, at + 64))) * 2;
    const data = '0x' + d.slice(at + 64, at + 64 + len);
    if (!ops.has(id)) ops.set(id, {id, block: Number(l.blockNumber), tx: l.transactionHash, calls: []});
    const o = ops.get(id), n = Number(BigInt(l.topics[2]));
    o.calls[n] = {target, data, ...describe(target, data)};
  }
  const changes = await Promise.all([...ops.values()].map(async (o) => {
    const t = Number(BigInt(await call(TIMELOCK, '0xd45c4435' + o.id.slice(2), urls)));
    return {...o, readyAt: t > 1 ? t : null, state: t === 0 ? 'cancelled' : t === 1 ? 'done' : t <= now ? 'ready to run' : 'waiting'};
  }));
  return {block: head, time: now, owner: asAddr(owner), delayDays: Number(BigInt(delay)) / 86400, admins, proposers, cancellers,
    releases: hashes.map((hash, i) => ({hash, allowed: allowed[i]})), changes};
}
