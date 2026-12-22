// Hands the mainnet app contract to a 30 day timelock, signed by the owner's own wallet.
// No library: the few ABI encodings needed are written out here and checked against `cast` in
// test.mjs. Works in the browser (window.ethereum) and in node (any EIP-1193 provider).
import {TIMELOCK_BYTECODE} from './bytecode.js';

export const DELAY = 2592000; // 30 days, in seconds
// one fixed salt: the hand-over is a single operation, done once
export const SALT = '0x' + '656e636c6176652d68616e646f7665722d7631'.padEnd(64, '0'); // "enclave-handover-v1"
export const ROLES = {
  admin: '0x' + '0'.repeat(64),
  proposer: '0xb09aa5aeb3702cfd50b6b62bc4532604938f21248a27a1d5ca736082b6819cc1',
  executor: '0xd8aa0f3194971a2a116679f7c2090f6939c8d4e01a2a8d7e41d55e5351469e63',
  canceller: '0xfd643c72710c63c0180259aba6b2d05451e3591a24e58b62239378085726f783',
};
const SEL = {
  transferOwnership: 'f2fde38b', acceptOwnership: '79ba5097', owner: '8da5cb5b', pendingOwner: 'e30c3978',
  updateDelay: '64d62353', getMinDelay: 'f27a0c92', hasRole: '91d14854',
  scheduleBatch: '8f2a0bb0', executeBatch: 'e38335e5', hashOperationBatch: 'b1c5f427', isOperationDone: '2ab0f529',
  schedule: '01d5062a', execute: '134008d3', hashOperation: '8065657f', isOperation: '31d50750', getTimestamp: 'd45c4435',
  addComposeHashAtEpoch: '81c0da5a', addComposeHash: 'dfc77223', removeComposeHashAtEpoch: 'c7e35ec4', allowedComposeHashes: '2f6622e5',
  deployAndRegisterApp: '8618169d',
  allowAnyDevice: '3440a16a', setAllowAnyDevice: '7c4beeb8', requireTcbUpToDate: '0aa58c83',
};

const DEPLOYED_TOPIC = '0xfd86d7f6962eba3b7a3bf9129c06c0b2f885e1c61ef2c9f0dbb856be0deefdee'; // AppDeployedViaFactory(appId, deployer)

// ---------------- ABI encoding (head/tail, 32 byte words) ----------------
const strip = (h) => h.replace(/^0x/, '').toLowerCase();
const word = (h) => { h = strip(h); if (h.length > 64 || /[^0-9a-f]/.test(h)) throw new Error('bad value ' + h); return h.padStart(64, '0'); };
const uint = (n) => word(BigInt(n).toString(16));
export const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(a);
const addr = (a) => { if (!isAddr(a)) throw new Error('not an address: ' + a); return word(a); };
const bytesTail = (h) => { h = strip(h); const pad = (64 - (h.length % 64)) % 64; return uint(h.length / 2) + h + '0'.repeat(pad); };
// one value: [is dynamic, encoding]
function one(type, v) {
  if (type === 'address') return [false, addr(v)];
  if (type === 'uint256') return [false, uint(v)];
  if (type === 'bytes32') return [false, word(v)];
  if (type === 'bytes') return [true, bytesTail(v)];
  if (type.endsWith('[]')) return [true, uint(v.length) + encode(v.map(() => type.slice(0, -2)), v)];
  throw new Error('type ' + type);
}
export function encode(types, values) {
  const parts = types.map((t, i) => one(t, values[i]));
  let head = '', tail = '', off = 32 * parts.length;
  for (const [dyn, e] of parts) {
    if (dyn) { head += uint(off); tail += e; off += e.length / 2; } else head += e;
  }
  return head + tail;
}
const calldata = (name, types = [], values = []) => '0x' + SEL[name] + encode(types, values);

// ---------------- the calls ----------------
export const deployData = (proposer) =>
  TIMELOCK_BYTECODE + encode(['uint256', 'address[]', 'address[]', 'address'], [0, [proposer], ['0x' + '0'.repeat(40)], '0x' + '0'.repeat(40)]);
export const transferOwnershipData = (to) => calldata('transferOwnership', ['address'], [to]);
// Phala registers the app for one machine only (allowAnyDevice false). Left so behind the timelock, a
// lost machine could not be replaced on another host for 30 days: switched on before the hand-over.
export const allowAnyDeviceData = () => calldata('setAllowAnyDevice', ['uint256'], [1]);
// First registration of the app at Phala's KMS contract, as its dashboard sends it, except that any
// machine is allowed from the start (the hand-over needs that on anyway). Upgrades stay possible.
export const registerData = (owner, device, hash) =>
  calldata('deployAndRegisterApp', ['address', 'uint256', 'uint256', 'bytes32', 'bytes32'], [owner, 0, 1, device, hash]);
// the new contract's address: what the KMS contract itself logged for this deployer
export function registeredApp(receipt, kms, deployer) {
  const l = receipt.logs.find((x) => x.address.toLowerCase() === kms.toLowerCase() && x.topics[0] === DEPLOYED_TOPIC && asAddr(x.topics[2]) === deployer.toLowerCase());
  if (!l) throw new Error('no app contract in the receipt of ' + receipt.transactionHash);
  return asAddr(l.topics[1]);
}
// the batch the timelock runs on itself, at delay 0, once: take the app contract (when it hands
// over in two steps), then raise its own delay to 30 days for every later operation
export function handOverBatch(app, timelock, twoStep) {
  const targets = [], datas = [];
  if (twoStep) { targets.push(app); datas.push(calldata('acceptOwnership')); }
  targets.push(timelock); datas.push(calldata('updateDelay', ['uint256'], [DELAY]));
  return {targets, values: targets.map(() => 0), datas};
}
const batchArgs = (b) => [b.targets, b.values, b.datas, '0x' + '0'.repeat(64), SALT];
export const scheduleBatchData = (b) =>
  calldata('scheduleBatch', ['address[]', 'uint256[]', 'bytes[]', 'bytes32', 'bytes32', 'uint256'], [...batchArgs(b), 0]);
export const executeBatchData = (b) =>
  calldata('executeBatch', ['address[]', 'uint256[]', 'bytes[]', 'bytes32', 'bytes32'], batchArgs(b));

// a later upgrade: allow one more compose hash, through the timelock, 30 days after proposing it.
// The salt is the hash itself, so each hash is its own operation and can be found again from it alone.
export const isHash = (h) => /^0x[0-9a-fA-F]{64}$/.test(h) && !/^0x0{64}$/.test(h);
export function upgradeOp(app, hash, atEpoch = true) {
  if (!isHash(hash)) throw new Error('not a compose hash: ' + hash);
  const data = atEpoch ? calldata('addComposeHashAtEpoch', ['uint256', 'bytes32'], [0, hash]) : calldata('addComposeHash', ['bytes32'], [hash]);
  return {target: app, value: 0, data, predecessor: '0x' + '0'.repeat(64), salt: hash.toLowerCase()};
}
const opArgs = (o) => [o.target, o.value, o.data, o.predecessor, o.salt];
const OP_TYPES = ['address', 'uint256', 'bytes', 'bytes32', 'bytes32'];
// Takes back the permission of one release; for the owner's wallet, before the hand-over.
export const removeData = (hash) => { if (!isHash(hash)) throw new Error('not a hash: ' + hash); return calldata('removeComposeHashAtEpoch', ['uint256', 'bytes32'], [0, hash]); };
export const scheduleData = (o) => calldata('schedule', [...OP_TYPES, 'uint256'], [...opArgs(o), DELAY]);
export const executeData = (o) => calldata('execute', OP_TYPES, opArgs(o));

// ---------------- talking to the wallet ----------------
const rpc = (p, method, params = []) => p.request({method, params});
export async function read(p, to, name, types = [], values = []) {
  return rpc(p, 'eth_call', [{to, data: calldata(name, types, values)}, 'latest']);
}
const asAddr = (r) => '0x' + strip(r).slice(-40);
export async function ownerOf(p, app) { return asAddr(await read(p, app, 'owner')); }
// null: the contract hands over in one step (plain Ownable)
export async function pendingOwnerOf(p, app) {
  try { return asAddr(await read(p, app, 'pendingOwner')); } catch { return null; }
}
export async function minDelay(p, tl) { return Number(BigInt(await read(p, tl, 'getMinDelay'))); }
export async function anyDevice(p, app) { return BigInt(await read(p, app, 'allowAnyDevice')) === 1n; }
export async function tcbRequired(p, app) { return BigInt(await read(p, app, 'requireTcbUpToDate')) === 1n; }
export async function hasRole(p, tl, role, who) { return BigInt(await read(p, tl, 'hasRole', ['bytes32', 'address'], [role, who])) === 1n; }

export async function opId(p, tl, o) { return read(p, tl, 'hashOperation', OP_TYPES, opArgs(o)); }
export async function batchId(p, tl, b) { return read(p, tl, 'hashOperationBatch', ['address[]', 'uint256[]', 'bytes[]', 'bytes32', 'bytes32'], batchArgs(b)); }
export async function isOperation(p, tl, id) { return BigInt(await read(p, tl, 'isOperation', ['bytes32'], [id])) === 1n; }
// 0: not proposed, 1: done, else the unix time it may run from
export async function readyAt(p, tl, id) { return Number(BigInt(await read(p, tl, 'getTimestamp', ['bytes32'], [id]))); }
export async function composeAllowed(p, app, hash) { return BigInt(await read(p, app, 'allowedComposeHashes', ['bytes32'], [hash])) === 1n; }
// Which add function the app contract has (dstack 0.6.x: addComposeHashAtEpoch), tried as the timelock would call it.
export async function hasAtEpoch(p, app, tl) {
  try { await rpc(p, 'eth_call', [{from: tl, to: app, data: upgradeOp(app, '0x' + '01'.padStart(64, '0')).data}, 'latest']); return true; } catch { return false; }
}

export async function sendAndWait(p, tx, onHash = () => {}) {
  tx = {value: '0x0', ...tx};
  // wallets sometimes fail to estimate a contract creation: ask the node and send the limit along
  if (!tx.gas) tx.gas = '0x' + (BigInt(await rpc(p, 'eth_estimateGas', [tx])) * 5n / 4n).toString(16);
  const hash = await rpc(p, 'eth_sendTransaction', [tx]);
  onHash(hash);
  for (let i = 0; i < 900; i++) {
    const r = await rpc(p, 'eth_getTransactionReceipt', [hash]);
    if (r) {
      if (r.status !== '0x1') throw new Error('the transaction failed on chain: ' + hash);
      return r;
    }
    await new Promise((ok) => setTimeout(ok, 2000));
  }
  throw new Error('no receipt after 30 minutes: ' + hash);
}

// Everything a user (and we) should see after the hand-over, as [ok, what] lines.
export async function check(p, app, tl, wallet) {
  const lines = [];
  const own = await ownerOf(p, app);
  lines.push([own.toLowerCase() === tl.toLowerCase(), `the app contract is owned by the timelock (${own})`]);
  const d = await minDelay(p, tl);
  lines.push([d === DELAY, `timelock delay is ${d} seconds (${(d / 86400).toFixed(1)} days)`]);
  lines.push([await hasRole(p, tl, ROLES.proposer, wallet), `the team wallet may only propose`]);
  lines.push([!(await hasRole(p, tl, ROLES.admin, wallet)), `the team wallet is not a timelock admin (nobody can skip the delay)`]);
  lines.push([await hasRole(p, tl, ROLES.executor, '0x' + '0'.repeat(40)), `anyone may run a proposal once the delay has passed`]);
  lines.push([await anyDevice(p, app), `a lost machine can be replaced on another host (allowAnyDevice is on)`]);
  lines.push([!(await tcbRequired(p, app)), `a new Intel advisory does not cut off the key (requireTcbUpToDate is off)`]);
  return lines;
}
