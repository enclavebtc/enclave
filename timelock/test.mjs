// Runs the whole hand-over against a local anvil chain, with MockApp standing in for the dstack
// app contract, then checks the 30 day delay holds. Also compares the hand-written ABI encoding
// with `cast calldata`.  Usage: anvil --port 8546 &  node test.mjs
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import * as T from './timelock.js';

const URL = process.env.RPC ?? 'http://127.0.0.1:8546';
let id = 0;
const p = {
  async request({method, params}) {
    const r = await (await fetch(URL, {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({jsonrpc: '2.0', id: ++id, method, params})})).json();
    if (r.error) throw new Error(r.error.message);
    return r.result;
  },
};
let fails = 0;
const ok = (cond, what) => { console.log((cond ? 'ok   ' : 'FAIL ') + what); if (!cond) fails++; };
const reverts = async (f, what) => { try { await f(); ok(false, what + ' (it went through)'); } catch { ok(true, what); } };
const cast = (...a) => execFileSync('cast', a, {encoding: 'utf8'}).trim();

const [owner, stranger] = await p.request({method: 'eth_accounts', params: []});
const send = (from, to, data) => T.sendAndWait(p, {from, to, data, gas: '0x' + (3_000_000).toString(16)});

// the encoder, against cast
const b0 = T.handOverBatch('0x' + '11'.repeat(20), '0x' + '22'.repeat(20), true);
ok(T.scheduleBatchData(b0) === cast('calldata', 'scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)',
  `[${b0.targets}]`, `[${b0.values}]`, `[${b0.datas}]`, '0x' + '0'.repeat(64), T.SALT, '0'), 'scheduleBatch encoding equals cast');
ok(T.executeBatchData(b0) === cast('calldata', 'executeBatch(address[],uint256[],bytes[],bytes32,bytes32)',
  `[${b0.targets}]`, `[${b0.values}]`, `[${b0.datas}]`, '0x' + '0'.repeat(64), T.SALT), 'executeBatch encoding equals cast');
ok(T.deployData(owner).endsWith(cast('abi-encode', 'f(uint256,address[],address[],address)', '0', `[${owner}]`, `[${'0x' + '0'.repeat(40)}]`, '0x' + '0'.repeat(40)).slice(2)),
  'constructor arguments equal cast');

// the app contract, owned by the wallet (as after the Phala deploy)
const mock = JSON.parse(readFileSync('out/MockApp.sol/MockApp.json', 'utf8')).bytecode.object;
const app = (await T.sendAndWait(p, {from: owner, data: mock, gas: '0x' + (3_000_000).toString(16)})).contractAddress;
ok((await T.ownerOf(p, app)).toLowerCase() === owner.toLowerCase(), 'app contract owned by the wallet');

ok(!(await T.anyDevice(p, app)), 'app contract starts tied to one machine, as Phala leaves it');
ok(T.allowAnyDeviceData() === cast('calldata', 'setAllowAnyDevice(bool)', 'true'), 'setAllowAnyDevice encoding equals cast');
await send(owner, app, T.allowAnyDeviceData());
ok(await T.anyDevice(p, app), 'any machine allowed before the hand-over');

// 1. timelock, 2. transferOwnership, 3. schedule and execute the hand-over batch
const tl = (await T.sendAndWait(p, {from: owner, data: T.deployData(owner), gas: '0x' + (5_000_000).toString(16)})).contractAddress;
ok(T.isAddr(tl), 'timelock deployed at ' + tl);
await send(owner, app, T.transferOwnershipData(tl));
const pending = await T.pendingOwnerOf(p, app);
ok(pending?.toLowerCase() === tl.toLowerCase(), 'two-step ownership: the timelock is pending owner');
const batch = T.handOverBatch(app, tl, true);
await send(owner, tl, T.scheduleBatchData(batch));
await send(stranger, tl, T.executeBatchData(batch)); // anyone may execute
for (const [good, what] of await T.check(p, app, tl, owner)) ok(good, what);
ok(!(await T.hasRole(p, tl, T.ROLES.proposer, stranger)), 'a stranger may not propose');

// afterwards: an upgrade (one more compose hash) takes 30 days, and nothing goes around it
const h = '0x' + 'ab'.repeat(32);
ok(await T.hasAtEpoch(p, app, tl), 'the app contract has addComposeHashAtEpoch (called as the timelock)');
const op = T.upgradeOp(app, h);
await reverts(() => send(owner, app, op.data), 'the wallet can no longer change the app contract directly');
const short = '0x01d5062a' + T.encode(['address', 'uint256', 'bytes', 'bytes32', 'bytes32', 'uint256'], [op.target, 0, op.data, op.predecessor, op.salt, 86400]);
await reverts(() => send(owner, tl, short), 'a proposal with a shorter delay is refused');
await reverts(() => send(stranger, tl, T.scheduleData(op)), 'a stranger cannot propose');
await send(owner, tl, T.scheduleData(op));
const opid = await T.opId(p, tl, op);
const at = await T.readyAt(p, tl, opid);
const now = Number(BigInt((await p.request({method: 'eth_getBlockByNumber', params: ['latest', false]})).timestamp));
ok(at - now >= T.DELAY - 5 && at - now <= T.DELAY, 'the proposal may run 30 days from now');
await reverts(() => send(stranger, tl, T.executeData(op)), 'it cannot run before the delay');
await p.request({method: 'evm_increaseTime', params: [T.DELAY - 60]});
await p.request({method: 'evm_mine', params: []});
await reverts(() => send(stranger, tl, T.executeData(op)), 'not one minute early either');
await p.request({method: 'evm_increaseTime', params: [61]});
await p.request({method: 'evm_mine', params: []});
ok(!(await T.composeAllowed(p, app, h)), 'not allowed yet before it runs');
await send(stranger, tl, T.executeData(op));
ok(await T.composeAllowed(p, app, h), 'after 30 days anyone can run it, and the hash is allowed');
ok((await T.readyAt(p, tl, opid)) === 1, 'the operation reads as done');

console.log(fails ? `${fails} FAILED` : 'all passed');
process.exit(fails ? 1 : 0);
