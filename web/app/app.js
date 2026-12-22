// Enclave web app. Money moves only by commands signed here with the account key and checked
// inside the enclave; the server relays them and keeps the social side (pictures, comments).
import {newKey, validKey, publicKey, signRequest, addressScript} from './secp.js';

const $ = s => document.querySelector(s);
const S = {info: null, me: null, sk: null, tick: null, books: null, names: {}};
const FEE_BPS = 100n;

// ---------- helpers ----------
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const nf = new Intl.NumberFormat('en-US');
const sats = n => nf.format(Number(n ?? 0)) + ' sats';
function compact(n) {
  n = Number(n ?? 0);
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(2).replace(/\.?0+$/, '') + 'B';
  if (a >= 1e6) return (n / 1e6).toFixed(2).replace(/\.?0+$/, '') + 'M';
  if (a >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'K';
  return nf.format(Math.round(n));
}
const short = pk => pk ? pk.slice(0, 6) + '..' + pk.slice(-4) : '';
// a transaction on a public explorer (none on regtest)
const txLink = txid => {
  const base = {mainnet: 'https://mempool.space/tx/', signet: 'https://mempool.space/signet/tx/'}[S.info?.network];
  const t = txid.slice(0, 10) + '..' + txid.slice(-6);
  return base ? el('a', {class: 'sub lnk', href: base + txid, target: '_blank', rel: 'noopener'}, t) : el('span', {class: 'sub'}, t);
};
// an address with its first and last six characters in bold, the part people actually compare
const addrCheck = a => el('div', {class: 'addr addrcheck'}, el('b', {}, a.slice(0, 6)), a.slice(6, -6), el('b', {}, a.slice(-6)));
// "01" is the enclave's burn account: buyback tokens go there and never leave
const BURN = '01';
const who = pk => pk === BURN ? 'Buyback, burned' : pk === S.me?.user ? 'you' : (S.names[pk] ?? short(pk));
// an account's name (or short key) that opens its profile
const whoLink = (pk, extra = '', cls = '') => pk === BURN ? el('span', {class: 'neon'}, who(pk) + extra) : el('a', {class: 'ulink ' + cls, href: '#/u/' + pk}, who(pk) + extra);
function ago(t) {
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return Math.floor(s) + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}
// When this browser first saw each deposit that is still on its way. One it first sees already in a
// block has no known time, and shows none.
function firstSeen(waiting) {
  let was = {};
  try { was = JSON.parse(localStorage.getItem('enclave.seen')) || {}; } catch {}
  const now = Object.fromEntries(waiting.map(w => [w.outpoint, was[w.outpoint] || (w.confirmations ? 0 : Date.now())]));
  localStorage.setItem('enclave.seen', JSON.stringify(now));
  return now;
}
const pct = v => (v >= 0 ? '+' : '') + Number(v).toFixed(1) + '%';
function toast(msg, err = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(toast.h);
  toast.h = setTimeout(() => t.className = 'toast' + (err ? ' err' : ''), err ? 6000 : 3200);
}
function guard(fn) {
  return async function (ev) {
    const b = ev?.currentTarget instanceof HTMLButtonElement ? ev.currentTarget : null;
    if (b) b.disabled = true;
    try { await fn.call(this, ev); } catch (e) { toast(cleanErr(e), true); } finally { if (b) b.disabled = false; }
  };
}
const cleanErr = e => String(e.message || e).replace(/^refused:\s*/, '').replace(/^\w/, c => c.toUpperCase());
async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(body)});
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j;
}
function pic(c, cls = '') {
  return c.image ? el('img', {class: 'pic ' + cls, src: c.image, alt: ''}) : el('div', {class: 'pic ' + cls}, (c.ticker || '?').slice(0, 4));
}
async function copy(text) { await navigator.clipboard.writeText(text); toast('Copied'); }

// ---------- account ----------
function loadKey() {
  let sk = localStorage.getItem('enclave.key');
  if (!sk || !validKey(sk)) { sk = newKey(); localStorage.setItem('enclave.key', sk); localStorage.removeItem('enclave.wallet'); }
  S.sk = sk;
}
function nonce() {
  // the current time in ms; the server's if this device's clock is behind
  const n = Math.max(Date.now(), Number(S.info?.now || 0), Number(localStorage.getItem('enclave.nonce') || 0) + 1);
  localStorage.setItem('enclave.nonce', String(n));
  return n;
}
// Signed commands leave one at a time, in the order of their numbers: two in flight could
// arrive swapped, and the enclave refuses a number lower than the last it saw. A refused number
// (another tab or device was ahead) is signed again once with a fresh one.
let sendLine = Promise.resolve();
function send(req, extra = {}) {
  const run = async () => {
    for (let again = 0; ; again++) {
      const signed = await signRequest({...req, pool: S.info.pool}, S.sk, nonce());
      try {
        const r = await api('/api/send', {req: signed, ...extra});
        if (r.warning) toast(r.warning, true);
        return r.result;
      } catch (e) {
        if (again || !/nonce already used/.test(e.message)) throw e;
      }
    }
  };
  const p = sendLine.then(run, run);
  sendLine = p.catch(() => {});
  return p;
}
// A signed-in account registers once, so the exchange watches its deposit address. Signed by the
// key: nobody can register for someone else. Until it has, a deposit would not be noticed.
async function register() {
  if (S.me?.watched || !signedIn()) return;
  try {
    await api('/api/register', await signRequest({cmd: 'register'}, S.sk, nonce()));
    S.me.watched = true;
  } catch {}
}
// The deposit address is handed out only once the exchange watches it.
function depositAddress() {
  if (!S.me?.watched) throw new Error('Your deposit address is not ready yet. Try again in a moment.');
  return S.me.address;
}
async function loadMe() {
  S.me = await api(mePath());
  await register();
  renderAcct();
  claimDeposits();
}
// BTC that reached the deposit address: only the owner says it is plain BTC (an output that
// carries tokens must not be spent as BTC), so the browser signs the credit.
S.claimed = new Set();
// The account's page data. On the wallet page the server also looks at the deposit address
// right away (elsewhere it does so every 2 minutes, or while a payment is on its way).
const mePath = () => '/api/me?user=' + publicKey(S.sk) + (location.hash.startsWith('#/wallet') ? '&scan=1' : '');
async function claim(outpoint) {
  S.claimed.add(outpoint);
  try {
    const r = await send({cmd: 'ex_credit_btc', outpoint});
    toast(`Deposit of ${sats(r.credited_sats)} credited`);
    return true;
  } catch (e) {
    if (!/already credited/.test(e.message)) S.claimed.delete(outpoint);
    throw e;
  }
}
// What the enclave keeps from every deposit for its heartbeat fund; a deposit of that much or less is not taken.
const depFee = () => Number(S.info?.deposit_fee || 0);
S.claimErr = {};
async function claimDeposits() {
  for (const w of S.me?.waiting ?? []) {
    if (w.confirmations < (S.info?.min_conf ?? 1) || S.claimed.has(w.outpoint) || w.sats <= depFee()) continue;
    try { await claim(w.outpoint); delete S.claimErr[w.outpoint]; } catch (e) { S.claimErr[w.outpoint] = e.message; }
    S.me = await api(mePath());
    renderAcct();
  }
}
// An account is always a UniSat wallet's. Signed out, the browser keeps a spare key so every
// page still loads, but it is never shown or used as an account.
const signedIn = () => !!localStorage.getItem('enclave.wallet');
function needSignIn(what) { if (!signedIn()) throw new Error('Sign in with UniSat first to ' + what + '.'); }
function renderAcct() {
  const a = $('#acct');
  a.hidden = !signedIn();
  a.replaceChildren(el('span', {}, nf.format(Number(S.me?.sats ?? 0)) + ' sats'), el('span', {}, S.names[S.me?.user] ?? short(S.me?.user)));
  const b = $('#login');
  if (b) b.hidden = !!localStorage.getItem('enclave.wallet');
  const n = $('#navme');
  if (n) {
    const was = n.hidden;
    n.hidden = !signedIn();
    if (S.me) n.href = '#/u/' + S.me.user;
    if (was !== n.hidden) slide();
  }
}

// ---------- sign in with UniSat ----------
// The account key is made from a signature UniSat gives over a fixed message. The same wallet
// gives the same signature on any device, so it opens the same account there and needs no backup.
// The signature never leaves this browser: it is the key.
const unisat = () => { const u = window.unisat; return u && !(u.isOkxWallet || u.isOKExWallet || u.isTokenPocket || u.isBinance) ? u : null; };
const WALLET_HRP = {mainnet: 'bc1', signet: 'tb1', testnet: 'tb1', regtest: 'bcrt1'};
const loginMessage = a => `Enclave account\n\nSigning this opens your Enclave account. This signature is your account key: anyone who has it controls the account. Sign it only on enclavebtc.fun.\n\nWallet ${a}`;
async function keyFromSignature(sig) {
  let h = new Uint8Array([...new TextEncoder().encode('enclave-account-v1:'), ...Uint8Array.from(atob(sig), c => c.charCodeAt(0))]);
  for (;;) {
    h = new Uint8Array(await crypto.subtle.digest('SHA-256', h));
    const k = [...h].map(b => b.toString(16).padStart(2, '0')).join('');
    if (validKey(k)) return k;
  }
}
async function signInUnisat() {
  const w = unisat();
  if (!w) { window.open('https://unisat.io/download', '_blank', 'noopener'); throw new Error('UniSat was not found in this browser. Install it, then reload the page.'); }
  const net = S.info.network, want = WALLET_HRP[net];
  let [a] = await w.requestAccounts();
  if (!a?.startsWith(want) && net !== 'regtest') { await w.switchChain?.(net === 'mainnet' ? 'BITCOIN_MAINNET' : 'BITCOIN_SIGNET'); [a] = await w.getAccounts(); }
  if (!a?.startsWith(want)) throw new Error(`UniSat is on another network. Switch it to ${net}, then try again.`);
  const m = loginMessage(a);
  const s1 = await w.signMessage(m, 'ecdsa');
  toast('Sign once more: this checks that UniSat signs the same way every time');
  const s2 = await w.signMessage(m, 'ecdsa');
  if (!s1 || s1 !== s2) throw new Error('UniSat gave two different signatures, so it could not open this account again. Update UniSat, then try again.');
  const k = await keyFromSignature(s1);
  localStorage.setItem('enclave.key', k); localStorage.setItem('enclave.wallet', a);
  S.sk = k;
  await loadMe(); await route(); watchUnisat();
  toast('Signed in with UniSat ' + short(a));
}
function signOut(why) {
  localStorage.removeItem('enclave.key'); localStorage.removeItem('enclave.wallet');
  loadKey();
  loadMe().then(route).catch(() => {});
  toast(why || 'Signed out', !!why);
}
// UniSat moved to another account: that is another Enclave account, so sign this one out
let watching = false;
function watchUnisat() {
  const w = unisat();
  if (watching || !w?.on || !localStorage.getItem('enclave.wallet')) return;
  watching = true;
  w.on('accountsChanged', list => {
    const was = localStorage.getItem('enclave.wallet'), now = Array.isArray(list) ? list[0] : null;
    if (was && now && now !== was) signOut(`UniSat switched to ${short(now)}, so ${short(was)} was signed out here. Sign in again to use it.`);
  });
}

// ---------- market maths (same integer rules as the enclave) ----------
function quoteBuy(c, pay) {
  pay = BigInt(pay);
  const x = BigInt(c.virtual) + BigInt(c.liquidity), y = BigInt(c.pool_tokens);
  const fee = (pay * FEE_BPS + 9999n) / 10000n, eff = pay - fee;   // rounded up, like the enclave
  const tokens = eff > 0n ? y * eff / (x + eff) : 0n;
  const after = Number(x + eff) / Number(y - tokens || 1n);
  return {tokens, fee, impact: (after / (Number(x) / Number(y)) - 1) * 100, mcapAfter: after * c.supply};
}
function quoteSell(c, dy) {
  dy = BigInt(dy);
  const x = BigInt(c.virtual) + BigInt(c.liquidity), y = BigInt(c.pool_tokens);
  const gross = dy > 0n ? x * dy / (y + dy) : 0n;
  const fee = (gross * FEE_BPS + 9999n) / 10000n;
  const after = Number(x - gross) / Number(y + dy);
  return {sats: gross - fee, fee, gross, short: gross > BigInt(c.liquidity), impact: (1 - after / (Number(x) / Number(y))) * 100, mcapAfter: after * c.supply};
}

// ---------- small parts ----------
// Dollars lead where a size is read (market caps, volumes, fees earned) and sats follow, small.
// Amounts you type or hold stay in sats, with dollars beside them. Without a fresh BTC price
// everything shows in sats alone. Nothing is priced or settled in dollars.
const cf = new Intl.NumberFormat('en-US', {notation: 'compact', maximumFractionDigits: 1});
function usd(s) {
  const p = S.info?.btc_usd;
  if (!p) return null;
  const v = Number(s) / 1e8 * p;
  if (v >= 10000) return '$' + cf.format(v);
  if (v >= 100) return '$' + nf.format(Math.round(v));
  if (v >= 0.01) return '$' + v.toFixed(2);
  return v > 0 ? '<$0.01' : '$0';
}
const about = s => usd(s) ? ' (' + usd(s) + ')' : '';
const money = s => usd(s) ? [usd(s), el('span', {class: 'aside2'}, compact(s) + ' sats')] : [compact(s) + ' sats'];
const stack = s => usd(s) ? [usd(s), el('span', {class: 'sub'}, compact(s) + ' sats')] : [compact(s)];
const moneyCell = (label, s) => usd(s) ? cell(label, usd(s), compact(s) + ' sats') : cell(label, compact(s), 'sats');
const cell = (label, value, unit, cls) => el('div', {class: 'cell'}, el('span', {class: 'cap dim'}, label),
  el('div', {class: 'v ' + (cls || '')}, value, unit ? el('small', {}, unit) : null));
const dl = (rows, cls = '') => el('dl', {class: 'dl ' + cls}, rows.filter(Boolean).flatMap(([k, v, c]) => [el('dt', {}, k), el('dd', {class: c || ''}, v)]));
const sec = (title, ...kids) => el('section', {class: 'sec'}, el('span', {class: 'cap dim'}, title), ...kids);
const seg = (opts, cur, on) => el('div', {class: 'seg'}, opts.map(([k, t]) => el('button', {class: k === cur ? 'on' : '', textContent: t, onclick: () => on(k)})));
const lnk = (text, onclick, cls = '') => el('button', {class: 'lnk ' + cls, textContent: text, onclick});
const arrow = () => el('span', {class: 'ar'}, '↗');
const field = (label, control, hint, tag = 'label') => el(tag, {class: 'field'}, el('span', {class: 'cap'}, label),
  el('div', {}, control, hint ? el('span', {class: 'hint'}, hint) : null));
// Long lists show one page at a time. The chosen page survives the redraw every few seconds.
const PAGES = {};
function paged(key, rows, per, render, [first, next] = ['Newer', 'Older']) {
  const pages = Math.max(1, Math.ceil(rows.length / per));
  const box = el('div');
  const draw = p => {
    PAGES[key] = p;
    box.replaceChildren(render(rows.slice(p * per, (p + 1) * per), p * per));
    if (pages > 1) box.append(el('div', {class: 'pager cap'},
      el('button', {class: 'lnk', disabled: p === 0, onclick: () => draw(p - 1)}, first),
      el('span', {class: 'dim'}, `${p + 1} of ${pages}`),
      el('button', {class: 'lnk', disabled: p === pages - 1, onclick: () => draw(p + 1)}, next)));
  };
  draw(Math.min(PAGES[key] ?? 0, pages - 1));
  return box;
}
const head = (title, text, ...right) => el('section', {class: 'head'}, el('div', {}, title, text), ...right);

// ---------- views ----------
async function viewBoard(root) {
  let sort = 'trending', q = '';
  const facts = el('div', {class: 'row'}), bar = el('div', {class: 'bar'}), list = el('div', {class: 'index'});
  const search = el('input', {placeholder: 'Search name or ticker', oninput: e => { q = e.target.value.trim().toLowerCase(); draw(); }});
  root.append(
    head(el('h1', {}, 'Sealed market'),
      el('p', {}, 'Launch a coin in one step. Balances and trades live inside an attested enclave, so trades settle at once, and your coins move only when your own key signs.'),
      el('div', {class: 'acts'}, el('a', {class: 'btn neon', href: '#/create'}, 'Create a coin', arrow()), el('a', {class: 'lnk', href: '#/reserves'}, 'See the reserves'))),
    facts, bar, list);
  let data = {coins: []};
  function drawBar() {
    bar.replaceChildren(seg([['trending', 'Trending'], ['new', 'New'], ['mcap', 'Market cap']], sort, k => { sort = k; drawBar(); draw(); }), search);
  }
  function draw() {
    let cs = data.coins.filter(c => !q || c.name.toLowerCase().includes(q) || c.ticker.toLowerCase().includes(q));
    const key = {trending: c => c.volume24 * 1e6 + (c.last_trade || 0) / 1e6, new: c => c.created || 0, mcap: c => c.mcap}[sort];
    cs = cs.sort((a, b) => key(b) - key(a));
    if (!cs.length) {
      list.replaceChildren(el('div', {class: 'empty'}, data.coins.length ? 'No coin matches.' : 'No coins yet. ', data.coins.length ? null : el('a', {href: '#/create', class: 'neon'}, 'Create the first one.')));
      return;
    }
    list.replaceChildren(
      el('div', {class: 'entry hd cap'}, el('span', {}, 'No'), el('span'), el('span', {}, 'Coin'), el('span'), el('span', {class: 'r'}, 'Market cap'), el('span', {class: 'r'}, '24h'), el('span', {class: 'r'}, 'Volume'), el('span', {class: 'r'}, 'Age')),
      ...cs.map((c, i) => el('a', {class: 'entry', href: '#/coin/' + c.id},
        el('span', {class: 'idx dim'}, String(i + 1).padStart(2, '0')),
        pic(c),
        el('div', {}, el('div', {class: 'name'}, c.name), el('div', {class: 'cap dim'}, '$' + c.ticker + ' by ' + who(c.creator))),
        el('div', {class: 'desc'}, c.description || ''),
        el('span', {class: 'fig r'}, stack(c.mcap)),
        el('span', {class: 'fig r ' + (c.change24 >= 0 ? 'up' : 'down')}, pct(c.change24)),
        el('span', {class: 'fig r'}, stack(c.volume24)),
        el('span', {class: 'fig r dim'}, c.created ? ago(c.created).replace(' ago', '') : ''))));
  }
  S.tick = async () => {
    data = await api('/api/coins');
    const vol = data.coins.reduce((a, c) => a + c.volume24, 0), trades = data.coins.reduce((a, c) => a + c.trades, 0);
    facts.replaceChildren(cell('Coins', data.coins.length), moneyCell('24h volume', vol), cell('Trades', nf.format(trades)),
      moneyCell('Held on chain', S.books?.sats_held ?? 0));
    draw();
  };
  drawBar();
  await S.tick?.();
}

async function viewCoin(root, id) {
  let c = await api('/api/coin?id=' + encodeURIComponent(id));
  let side = 'buy', tab = 'trades', kind = 'market';
  const facts = el('div', {class: 'row'});
  const chartBox = el('div', {class: 'chart'});
  const tabs = el('div', {class: 'tabs'}), below = el('div', {class: 'below'});
  const amount = el('input', {inputmode: 'numeric', placeholder: '0', oninput: () => drawQuote()});
  const unit = el('span', {class: 'cap'}), sideSeg = el('div'), kindSeg = el('div'), presets = el('div', {class: 'presets'}), quote = el('div');
  // The market cap a limit order waits for is typed in dollars, the way caps are read everywhere
  // else, and sent in sats at the BTC price of that moment: the enclave knows no dollars. Without
  // a BTC price it is typed in sats.
  const capIn = el('input', {inputmode: 'decimal', placeholder: '0', oninput: () => drawQuote()});
  const capUnit = el('span', {class: 'cap'});
  const capRow = el('div', {}, el('span', {class: 'cap dim'}, 'At market cap'), el('div', {class: 'amt'}, capIn, capUnit));
  const capSats = () => {
    const p = S.info?.btc_usd, v = Number(capIn.value);
    if (!v) return 0;
    return p ? Math.round(v / p * 1e8) : Math.round(v);
  };
  // What the form last showed for the cap. The order sends exactly these sats: a BTC price that
  // moves, or goes missing, between the draw and the click must not change what gets signed.
  let shown = null;
  const orders = el('div');
  const go = el('button', {class: 'btn ink full'});
  const bal = el('span', {class: 'cap bal'});
  const pos = el('div');
  const links = Object.entries(c.links || {}).filter(([, v]) => v).map(([k, v]) => el('a', {class: 'lnk', href: v, target: '_blank', rel: 'noopener'}, {web: 'Website', x: 'X', telegram: 'Telegram'}[k] || k));

  root.append(
    el('a', {class: 'crumb cap', href: '#/'}, '← All coins'),
    el('section', {class: 'coinhead'}, pic(c, 'big'),
      el('div', {}, el('h1', {}, c.name),
        el('div', {class: 'meta cap'}, el('span', {class: 'neon'}, '$' + c.ticker), el('span', {}, 'by ', whoLink(c.creator)), c.created ? el('span', {}, ago(c.created)) : null, ...links),
        c.description ? el('p', {}, c.description) : null)),
    facts,
    el('div', {class: 'split', style: 'margin-top:.75rem'},
      el('div', {}, chartBox, tabs, below),
      el('div', {class: 'aside'},
        el('div', {class: 'ticket'}, sideSeg, kindSeg, el('div', {class: 'amt'}, amount, unit), presets, capRow, quote, go, bal),
        orders, pos,
        sec('Contract', el('div', {class: 'addr'}, c.id),
          el('div', {class: 'acts', style: 'margin-top:.8rem'}, lnk('Copy contract id', guard(() => copy(c.id)))),
          el('p', {class: 'note'}, 'Supply ' + nf.format(c.supply) + '. Fee 1% per trade: half to the creator, half to Enclave.'
            + (S.info.buyback === c.id ? ' This is Enclave\'s own coin: half of Enclave\'s share of every trade on every coin buys it back, and the enclave burns what it buys.' : ''))))));

  // chart: market cap candles, one per minute
  let chart, series;
  function candles() {
    const out = [];
    for (const t of c.history) {
      const time = Math.floor(t.t / 60000) * 60, o = t.price_before * c.supply, cl = t.price * c.supply;
      const last = out[out.length - 1];
      if (last && last.time === time) { last.high = Math.max(last.high, o, cl); last.low = Math.min(last.low, o, cl); last.close = cl; }
      else out.push({time, open: last ? last.close : o, high: Math.max(o, cl), low: Math.min(o, cl), close: cl});
    }
    return out;
  }
  function drawChart() {
    const data = candles();
    if (!data.length) { chartBox.replaceChildren(el('div', {class: 'none cap'}, 'No trades yet')); chart = null; return; }
    if (!chart) {
      chartBox.replaceChildren();
      const L = window.LightweightCharts;
      chart = L.createChart(chartBox, {autoSize: true, layout: {background: {color: 'transparent'}, textColor: 'rgba(241,241,238,.52)', fontFamily: 'IBM Plex Mono', fontSize: 11, attributionLogo: false},
        grid: {vertLines: {visible: false}, horzLines: {color: 'rgba(241,241,238,.08)'}}, rightPriceScale: {borderVisible: false},
        timeScale: {borderVisible: false, timeVisible: true, secondsVisible: false, maxBarSpacing: 14, rightOffset: 4}, crosshair: {mode: 0}});
      series = chart.addSeries(L.CandlestickSeries, {upColor: '#8fd6a6', downColor: '#f2836b', borderVisible: false, wickUpColor: '#8fd6a6', wickDownColor: '#f2836b',
        priceFormat: {type: 'custom', formatter: v => usd(v) ?? compact(v), minMove: 1}});
      series.setData(data);
      chart.timeScale().fitContent();
    } else series.setData(data);
  }

  function drawFacts() {
    facts.replaceChildren(...[moneyCell('Market cap', c.mcap), cell('24h', pct(c.change24), null, c.change24 >= 0 ? 'up' : 'down'),
      moneyCell('24h volume', c.volume24), moneyCell('Creator earned', c.creator_fees),
      c.burned > 0 ? cell('Burned', compact(c.burned), '$' + c.ticker) : null].filter(Boolean));
  }
  const myTokens = () => BigInt(S.me?.holdings.find(h => h.coin.id === c.id)?.tokens ?? 0);
  const balText = () => !signedIn() ? 'Your UniSat wallet opens your account' : side === 'buy' ? 'Balance ' + sats(S.me?.sats) : 'Balance ' + nf.format(myTokens()) + ' $' + c.ticker;
  function drawPanel() {
    sideSeg.replaceChildren(seg([['buy', 'Buy'], ['sell', 'Sell']], side, k => { side = k; amount.value = ''; drawPanel(); }));
    kindSeg.replaceChildren(seg([['market', 'Market'], ['limit', 'Limit']], kind, k => { kind = k; drawPanel(); }));
    capRow.style.display = kind === 'limit' ? '' : 'none';
    unit.textContent = side === 'buy' ? 'sats' : '$' + c.ticker;
    const opts = side === 'buy' ? [['10K', 10000], ['50K', 50000], ['100K', 100000], ['500K', 500000]] : [['25%', 25], ['50%', 50], ['75%', 75], ['100%', 100]];
    presets.replaceChildren(...opts.map(([t, v]) => lnk(t, () => {
      amount.value = side === 'buy' ? String(v) : String(myTokens() * BigInt(v) / 100n);
      drawQuote();
    })));
    if (signedIn()) go.replaceChildren((kind === 'limit' ? 'Place limit ' + side + ' $' : side === 'buy' ? 'Buy $' : 'Sell $') + c.ticker);
    else go.replaceChildren('Sign in to trade', arrow());
    bal.textContent = balText();
    drawQuote();
  }
  function drawQuote() {
    const v = amount.value.replace(/[^0-9]/g, '');
    if (amount.value !== v) amount.value = v;
    const n = v && v !== '0' ? v : null;
    const warn = t => el('span', {class: 'cap warnline'}, t);
    if (kind === 'limit') {
      const inUsd = !!S.info?.btc_usd;
      // dollars take one decimal point, sats none
      const cv = inUsd ? capIn.value.replace(/[^0-9.]/g, '').replace(/(\..*)\./g, '$1') : capIn.value.replace(/[^0-9]/g, '');
      if (capIn.value !== cv) capIn.value = cv;
      capUnit.textContent = inUsd ? 'USD' : 'sats';
      const at = capSats(), now = Number(c.mcap);
      shown = {sats: at, usd: inUsd, text: capIn.value};
      const bad = at && (side === 'buy' ? at >= now : at <= now);
      quote.replaceChildren(...[dl([['Market cap now', money(now)],
        ['Fills when it is', at ? [(side === 'buy' ? 'at or below ' : 'at or above ') + (usd(at) ?? compact(at) + ' sats'), usd(at) ? el('span', {class: 'aside2'}, nf.format(at) + ' sats') : null].filter(Boolean) : 'set a market cap'],
        ['Held until then', n ? (side === 'buy' ? sats(n) : nf.format(BigInt(n)) + ' $' + c.ticker) : '0']]),
        bad ? warn(side === 'buy' ? 'A limit buy waits for a lower market cap. Set it below now, or buy at market.' : 'A limit sell waits for a higher market cap. Set it above now, or sell at market.') : null,
        el('span', {class: 'cap dim'}, 'Never fills past your market cap. Cancel any time.' + (inUsd ? ' The order is kept in sats, at today\u2019s BTC price.' : ''))].filter(Boolean));
      return;
    }
    if (side === 'buy') {
      const q = n ? quoteBuy(c, n) : null;
      quote.replaceChildren(...[dl([['You get about', q ? nf.format(q.tokens) + ' $' + c.ticker : '0'], ['Fee 1%', q ? sats(q.fee) : '0 sats'],
        ['Price impact', q ? q.impact.toFixed(2) + '%' : '0.00%', q && q.impact > 5 ? 'down' : ''], ['Market cap after', money(q ? q.mcapAfter : c.mcap)]]),
        n && BigInt(n) > BigInt(S.me?.sats ?? 0) ? warn('More than your balance. Add sats in Wallet.') : null].filter(Boolean));
    } else {
      const q = n ? quoteSell(c, n) : null;
      quote.replaceChildren(...[dl([['You get about', q ? sats(q.sats) + about(q.sats) : '0 sats'], ['Fee 1%', q ? sats(q.fee) : '0 sats'],
        ['Price impact', q ? q.impact.toFixed(2) + '%' : '0.00%', q && q.impact > 5 ? 'down' : '']]),
        q?.short ? warn('The market holds only ' + sats(c.liquidity) + ' from buyers.') : null,
        n && BigInt(n) > myTokens() ? warn('More than you hold.') : null].filter(Boolean));
    }
  }
  go.onclick = guard(async () => {
    if (!signedIn()) { await signInUnisat(); return; }
    const v = amount.value;
    if (!v || v === '0') throw new Error('Enter an amount');
    if (kind === 'limit') {
      if (!shown || shown.text !== capIn.value || shown.usd !== !!S.info?.btc_usd) {
        drawQuote();
        throw new Error('The BTC price changed. Check the market cap shown and place the order again');
      }
      if (!shown.sats) throw new Error('Set the market cap the order waits for');
      const o = await send({cmd: 'ex_limit', contract: c.id, side, amount: Number(v), cap: shown.sats});
      toast(`Limit ${side} placed: fills at market cap ${usd(o.cap) ?? compact(o.cap) + ' sats'}`);
      amount.value = ''; capIn.value = '';
      await S.tick?.();
      return;
    }
    if (side === 'buy') {
      const q = quoteBuy(c, v);
      const r = await send({cmd: 'ex_buy', contract: c.id, pay_sats: Number(v), min_tokens: Number(q.tokens * 97n / 100n)});
      toast(`Bought ${nf.format(r.got_tokens)} $${c.ticker} for ${sats(r.paid_sats)}`);
    } else {
      const q = quoteSell(c, v);
      const r = await send({cmd: 'ex_sell', contract: c.id, tokens: Number(v), min_sats: Number(q.sats * 97n / 100n)});
      toast(`Sold ${nf.format(r.sold_tokens)} $${c.ticker} for ${sats(r.got_sats)}`);
    }
    amount.value = '';
    await S.tick?.();
  });
  let ordersKey = null;
  function drawOrders() {
    const mine = (S.me?.orders ?? []).filter(o => o.contract === c.id);
    // redraw only on a change, so a Cancel button never moves under the pointer
    const key = JSON.stringify(mine);
    if (key === ordersKey) return;
    ordersKey = key;
    orders.replaceChildren(mine.length ? sec('Your open orders', el('table', {},
      el('tr', {}, el('th', {}, 'Side'), el('th', {class: 'r'}, 'Held'), el('th', {class: 'r'}, 'At cap'), el('th', {class: 'r'}, 'Filled'), el('th', {})),
      mine.map(o => el('tr', {}, el('td', {class: 'cap ' + (o.side === 'buy' ? 'up' : 'down')}, o.side),
        el('td', {class: 'fig'}, o.side === 'buy' ? compact(o.amount) + ' sats' : compact(o.amount)),
        el('td', {class: 'fig'}, usd(o.cap) ?? compact(o.cap)),
        el('td', {class: 'fig dim'}, o.side === 'buy' ? compact(o.got_tokens) : compact(o.got_sats) + ' sats'),
        el('td', {class: 'r'}, lnk('Cancel', guard(async () => {
          const r = await send({cmd: 'ex_cancel', id: o.id});
          toast('Order cancelled: ' + (r.side === 'buy' ? sats(r.returned) : nf.format(r.returned) + ' $' + c.ticker) + ' back');
          await S.tick?.();
        }))))))) : '');
  }
  function drawPos() {
    const t = myTokens();
    const val = t > 0n ? quoteSell(c, t).sats : 0n;
    pos.replaceChildren(sec('Your position', dl([['Holding', nf.format(t) + ' $' + c.ticker], ['Sells for about', sats(val) + about(val)],
      c.creator === S.me?.user ? ['Your creator fees', sats(c.creator_fees) + about(c.creator_fees), 'neon'] : null])));
  }
  const reply = el('textarea', {placeholder: 'Say something about $' + c.ticker, maxLength: 500});
  function drawBelow() {
    tabs.replaceChildren(seg([['trades', 'Trades'], ['holders', 'Holders'], ['thread', 'Thread ' + c.comments.length]], tab, k => { tab = k; drawBelow(); }));
    if (tab === 'trades') {
      const all = [...c.history].reverse();
      below.replaceChildren(all.length ? paged('trades:' + c.id, all, 12, rows => el('table', {},
        el('tr', {}, el('th', {}, 'Account'), el('th', {}, 'Side'), el('th', {class: 'r'}, 'Sats'), el('th', {class: 'r'}, '$' + c.ticker), el('th', {class: 'r'}, 'Cap after'), el('th', {class: 'r'}, 'When')),
        rows.map(t => el('tr', {}, el('td', {class: 'cap'}, whoLink(t.user)), el('td', {class: 'cap ' + (t.side === 'buy' ? 'up' : 'down')}, t.side),
          el('td', {class: 'fig'}, nf.format(t.sats)), el('td', {class: 'fig'}, compact(t.tokens)), el('td', {class: 'fig'}, usd(t.price * c.supply) ?? compact(t.price * c.supply)), el('td', {class: 'fig dim when'}, ago(t.t))))))
        : el('div', {class: 'empty'}, 'No trades yet.'));
    } else if (tab === 'holders') {
      const all = [{user: null, tokens: c.pool_tokens}, ...c.holders];
      below.replaceChildren(paged('holders:' + c.id, all, 15, (rows, from) => el('table', {},
        el('tr', {}, el('th', {}, 'No'), el('th', {}, 'Account'), el('th', {class: 'r'}, '$' + c.ticker), el('th', {class: 'r'}, 'Share')),
        rows.map((h, j) => [h, from + j]).map(([h, i]) => el('tr', {}, el('td', {class: 'cap dim'}, i ? String(i).padStart(2, '0') : ''), el('td', {class: 'cap'}, h.user ? whoLink(h.user, h.user === c.creator ? ', creator' : '') : 'Market, inside the enclave'),
          el('td', {class: 'fig'}, nf.format(h.tokens)), el('td', {class: 'fig'}, (h.tokens / c.supply * 100).toFixed(2) + '%')))), ['Previous', 'Next']));
    } else {
      const post = el('button', {class: 'btn line', textContent: 'Post', onclick: guard(async () => {
        const text = reply.value.trim();
        needSignIn('post');
        if (!text) throw new Error('Write something first');
        await api('/api/comment', await signRequest({cmd: 'comment', contract: c.id, text}, S.sk, nonce()));
        reply.value = '';
        await S.tick?.();
        tab = 'thread'; drawBelow();
      })});
      below.replaceChildren(el('div', {class: 'reply'}, reply, post),
        c.comments.length ? paged('thread:' + c.id, [...c.comments].reverse(), 10, rows => el('div', {class: 'thread'}, rows.map(p => el('div', {class: 'post'},
          el('div', {class: 'h cap'}, whoLink(p.user, p.user === c.creator ? ', creator' : '', p.user === c.creator ? 'neon' : ''), el('span', {}, ago(p.t))),
          el('p', {}, p.text))))) : el('div', {class: 'empty'}, 'No replies yet. Comments are signed with your account key.'));
    }
  }
  S.tick = async () => {
    [c] = await Promise.all([api('/api/coin?id=' + encodeURIComponent(id)), loadMe()]);
    drawFacts(); drawChart(); drawPos(); drawOrders(); bal.textContent = balText(); drawQuote();
    if (tab !== 'thread' || !reply.value) drawBelow();
  };
  drawFacts(); drawPanel(); drawPos(); drawOrders(); drawBelow(); drawChart();
}

// limit orders in the activity list: what happened, and the amount in the unit it was held in
function orderAct(a) {
  const tk = a.ticker ? ' $' + a.ticker : '';
  if (a.kind === 'limit order') return {kind: 'limit ' + a.side + tk, status: 'placed', sats: a.side === 'buy' ? a.amount : null, tokens: a.side === 'sell' ? a.amount : null};
  if (a.kind === 'limit fill') return {kind: 'limit ' + a.side + ' fill' + tk, status: a.done ? 'filled' : 'part filled'};
  if (a.kind === 'coin launch') return {kind: 'coin launch' + tk + ', network cost'};
  if (a.kind === 'order cancelled') return {kind: 'cancelled ' + a.side + ' order' + tk, status: 'back in balance', sats: a.side === 'buy' ? a.returned : null, tokens: a.side === 'sell' ? a.returned : null};
  return {};
}

async function viewUser(root, pk) {
  const u = await api('/api/user?user=' + encodeURIComponent(pk));
  const mine = u.user === S.me?.user;
  const face = u.pic ? pic({image: u.pic.image, ticker: u.pic.ticker}, 'big') : el('div', {class: 'pic big'}, (u.name || u.user.slice(2)).slice(0, 4));
  const coinRow = c => el('a', {class: 'urow', href: '#/coin/' + c.id}, pic(c), el('b', {}, '$' + c.ticker), el('span', {class: 'dim'}, c.name));
  let form = null;
  if (mine) {
    const name = el('input', {value: u.name ?? '', maxLength: 20, placeholder: 'satoshi_fan', spellcheck: false, autocomplete: 'off'});
    const bio = el('textarea', {value: u.bio ?? '', maxLength: 160, rows: 2, placeholder: 'A line about you'});
    let chosen = u.pic?.id ?? null;
    const choices = [...u.created, ...u.holding.map(h => h.coin)].filter((c, i, all) => all.findIndex(d => d.id === c.id) === i);
    const picks = el('div', {class: 'picrow'});
    const drawPicks = () => picks.replaceChildren(...(choices.length ? choices.map(c => el('button', {type: 'button', class: 'picopt' + (chosen === c.id ? ' on' : ''), title: '$' + c.ticker,
      onclick: () => { chosen = chosen === c.id ? null : c.id; drawPicks(); }}, pic(c))) : [el('span', {class: 'hint'}, 'Buy or make a coin and you can use its picture here.')]));
    drawPicks();
    form = sec('Edit profile',
      field('Picture', picks, choices.length ? 'A coin you hold or made. Sell all of it and your picture goes back to plain.' : null, 'div'),
      field('Name', name, '3 to 20 letters, digits or _. Shown instead of your key. Can change once a day.'),
      field('Bio, optional', bio),
      el('button', {class: 'btn ink', onclick: guard(async () => {
        await api('/api/profile', await signRequest({cmd: 'profile', name: name.value.trim(), bio: bio.value, pic: chosen ?? ''}, S.sk, nonce()));
        S.names = await api('/api/names').catch(() => S.names);
        renderAcct(); toast('Profile saved'); await route();
      })}, 'Save profile'));
  }
  root.append(
    el('section', {class: 'coinhead'}, face,
      el('div', {}, el('h1', {}, u.name ?? short(u.user)),
        el('div', {class: 'meta cap'}, el('span', {class: 'neon'}, mine ? 'Your profile' : 'Profile'), lnk('Copy account key', guard(() => copy(u.user)))),
        u.bio ? el('p', {}, u.bio) : null)),
    form,
    el('div', {class: 'cols', style: 'margin-top:.75rem'},
      sec('Coins made', u.created.length ? el('div', {class: 'ulist'}, u.created.map(coinRow)) : el('div', {class: 'empty'}, 'None yet.')),
      sec('Holding', u.holding.length ? el('table', {},
        el('tr', {}, el('th', {}, 'Coin'), el('th', {class: 'r'}, 'Tokens')),
        u.holding.map(h => el('tr', {}, el('td', {class: 'cap'}, el('a', {href: '#/coin/' + h.coin.id, class: 'neon'}, '$' + h.coin.ticker)), el('td', {class: 'fig'}, nf.format(h.tokens)))))
        : el('div', {class: 'empty'}, 'No coins held.'))),
    el('div', {class: 'cols', style: 'margin-top:.75rem'},
      sec('Trades', u.trades.length ? paged('utrades:' + u.user, u.trades, 10, rows => el('table', {},
        el('tr', {}, el('th', {}, 'Coin'), el('th', {}, 'Side'), el('th', {class: 'r'}, 'Sats'), el('th', {class: 'r'}, 'When')),
        rows.map(t => el('tr', {}, el('td', {class: 'cap'}, el('a', {href: '#/coin/' + t.contract}, '$' + t.ticker)), el('td', {class: 'cap ' + (t.side === 'buy' ? 'up' : 'down')}, t.side),
          el('td', {class: 'fig'}, nf.format(t.sats)), el('td', {class: 'fig dim when'}, ago(t.t))))))
        : el('div', {class: 'empty'}, 'No trades yet.')),
      sec('Posts', u.posts.length ? paged('uposts:' + u.user, u.posts, 5, rows => el('div', {class: 'thread'}, rows.map(p => el('div', {class: 'post'},
        el('div', {class: 'h cap'}, el('a', {href: '#/coin/' + p.coin, class: 'neon'}, '$' + p.ticker), el('span', {}, ago(p.t))), el('p', {}, p.text)))))
        : el('div', {class: 'empty'}, 'No posts yet.'))));
}

// ---------- launching a coin ----------
// A coin's token is issued on Bitcoin first. The enclave opens its market once that is in a
// block and the creator signs the launch. The server keeps the waiting launch, so whichever
// browser is signed in to the account finishes it, on any page; nothing of it lives only here.
S.launch = {busy: false, note: '', error: '', draw: null};
const oldLaunchKey = () => 'enclave.launch.' + S.me.user;   // launches begun before the server kept them
function oldLaunch() { try { return JSON.parse(localStorage.getItem(oldLaunchKey())); } catch { return null; } }
function waitingLaunch() {
  if (!S.me) return null;
  if (S.me.launch) return S.me.launch;
  const o = oldLaunch();
  return o ? {ticker: o.req.ticker, name: o.meta.name, txid: o.req.outpoint.split(':')[0], first: o.first, old: true} : null;
}
const launchConfs = () => { const n = S.info?.min_conf ?? 1; return n === 1 ? 'its first confirmation, usually about 10 minutes' : `${n} confirmations, usually about ${n * 10} minutes`; };
const launchWaits = w => `$${w.ticker} is on Bitcoin and waits for ${launchConfs()}. Then its market opens by itself, on any page of Enclave you have open. If you close Enclave, it opens when you are back.`;
async function launchStep() {
  const L = S.launch;
  if (L.busy || !waitingLaunch()) return;
  L.busy = true;
  const say = t => { L.note = t; L.draw?.(); };
  try {
    let p = oldLaunch();
    const w = waitingLaunch();
    if (!w.old) {
      const st = (await api('/api/launch_status?user=' + S.me.user)).launch;
      S.me.launch = st;
      if (!st) { L.note = L.error = ''; L.draw?.(); return; }   // opened or dropped on another device
      if (st.confirmations < S.info.min_conf) { say(launchWaits(st)); return; }
      const f = (await api('/api/launch?user=' + S.me.user)).launch;
      if (!f) return;
      p = {req: {outpoint: f.outpoint, ticker: f.ticker, history: f.history, blinding: f.blinding, virtual_sats: f.virtual_sats, launch_fee: f.launch_fee}, meta: f.meta, first: f.first};
    }
    say(`Opening the market of $${p.req.ticker}...`);
    let r;
    try {
      r = await send({cmd: 'ex_launch', ...p.req}, {meta: p.meta});
    } catch (e) {
      if (/not proven|confirm/i.test(e.message)) { L.error = ''; say(launchWaits(w)); return; }
      L.error = e.message; L.draw?.();
      return;
    }
    L.error = '';
    localStorage.removeItem(oldLaunchKey());
    S.me.launch = null;
    if (p.first > 0) {
      say('First buy...');
      try {
        const c = await api('/api/coin?id=' + r.contract);
        await send({cmd: 'ex_buy', contract: r.contract, pay_sats: p.first, min_tokens: Number(quoteBuy(c, p.first).tokens * 97n / 100n)});
      } catch (e) { toast('$' + p.req.ticker + ' is live, but the first buy did not go through: ' + e.message, true); }
    }
    L.note = '';
    toast('$' + p.req.ticker + ' is live');
    if (location.hash.startsWith('#/create')) location.hash = '#/coin/' + r.contract;
    loadMe().catch(() => {});
  } catch (e) {
    L.error = e.message; L.draw?.();
  } finally {
    L.busy = false;
  }
}

async function viewCreate(root) {
  let image = null;
  const imgBox = el('div', {class: 'pic big'}, '+');
  const file = el('input', {type: 'file', accept: 'image/*', style: 'display:none', onchange: guard(async e => {
    const f = e.target.files[0];
    if (!f) return;
    image = await toImage(f);
    imgBox.replaceChildren(el('img', {src: image, style: 'width:100%;height:100%;object-fit:cover'}));
  })});
  const name = el('input', {maxLength: 40, placeholder: 'Satoshi Cat'});
  const ticker = el('input', {maxLength: 8, placeholder: 'SCAT', oninput: e => { e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, ''); }});
  const desc = el('textarea', {maxLength: 600, placeholder: 'What is it about?'});
  const web = el('input', {placeholder: 'https://'}), x = el('input', {placeholder: 'https://x.com/'}), tg = el('input', {placeholder: 'https://t.me/'});
  const first = el('input', {inputmode: 'numeric', placeholder: '0'});
  const status = el('p', {class: 'note'});
  const launch = el('button', {class: 'btn neon full', onclick: guard(async () => {
    needSignIn('make a coin');
    const t = ticker.value, n = name.value.trim(), fb = Number(first.value || 0);
    if (!/^[A-Z][A-Z0-9]{1,7}$/.test(t)) throw new Error('Ticker: 2 to 8 capital letters or digits, starting with a letter');
    if (!n) throw new Error('Give the coin a name');
    const cost = Number(S.info.launch_fee ?? 0), have = Number(S.me?.sats ?? 0);
    if (cost > have) throw new Error('Launching costs about ' + nf.format(cost) + ' sats, the network cost of the coin\'s token. Deposit some BTC first.');
    if (cost + fb > have) throw new Error('Launch cost plus first buy is more than your balance');
    for (const [v, k] of [[web.value.trim(), 'Website'], [x.value.trim(), 'X'], [tg.value.trim(), 'Telegram']]) if (v && !v.startsWith('https://')) throw new Error(k + ' link must start with https://');
    if (waitingLaunch()) throw new Error('One launch at a time: your other coin is still waiting for its confirmation.');
    status.textContent = 'Issuing ' + t + ' as an RGB asset and sending the whole supply to your deposit address...';
    try {
      const req = await signRequest({cmd: 'issue', ticker: t, name: n, first: fb}, S.sk, nonce());
      // the launch fee is paid first, inside the enclave, at the fee quoted just now
      let pay;
      if (S.info.launch_prepay) {
        S.info = await api('/api/info');
        pay = await signRequest({cmd: 'ex_launch_pay', fee: Number(S.info.launch_fee), pool: S.info.pool}, S.sk, nonce());
      }
      const r = await api('/api/issue', {req, pay, meta: {description: desc.value.trim(), image, links: {web: web.value.trim(), x: x.value.trim(), telegram: tg.value.trim()}}});
      S.me.launch = r.launch;
    } catch (e) { status.textContent = ''; throw e; }
    S.launch.note = S.launch.error = '';
    await loadMe().catch(() => {});   // the launch cost has left the balance
    await route();
    launchStep();
  })}, 'Launch coin');
  const pv = el('div', {class: 'preview'});
  function drawPv() {
    pv.replaceChildren(image ? el('img', {class: 'pic big', src: image, alt: ''}) : el('div', {class: 'pic big'}, ticker.value || '?'),
      el('div', {}, el('div', {class: 'name'}, name.value.trim() || 'Your coin'),
        el('div', {class: 'cap dim'}, '$' + (ticker.value || 'TICKER') + ' by you, starts at ' + (usd(S.info.start_cap) ? usd(S.info.start_cap) + ', ' : '') + compact(S.info.start_cap) + ' sats'),
        desc.value.trim() ? el('p', {}, desc.value.trim()) : null));
  }
  for (const i of [name, ticker, desc]) i.addEventListener('input', drawPv);
  file.addEventListener('change', () => setTimeout(drawPv, 300));
  drawPv();
  const formSec = sec('Coin details',
        field('Picture', el('div', {class: 'imgpick'}, imgBox, el('div', {}, lnk('Choose picture', () => file.click()), el('span', {class: 'hint'}, 'Square works best.')), file), null, 'div'),
        el('div', {class: 'pair'}, field('Name', name), field('Ticker', ticker)),
        field('Description', desc),
        el('div', {class: 'trio'}, field('Website', web), field('X', x), field('Telegram', tg)),
        field('First buy, optional', first, 'In sats. Sent the moment the market opens, from this page: keep it open. Same price as everyone else, and someone else can still be faster.'),
        el('p', {class: 'note'}, 'Making a coin costs about ' + sats(S.info.launch_fee ?? 0) + ' from your balance, the network cost of its token on Bitcoin.'),
        launch, status);
  // one launch at a time: while one waits for Bitcoin, its card stands where the form would be
  function pendingCard(w) {
    const note = el('p', {class: 'note'}), trouble = el('div'), picBox = el('div', {class: 'pic big'}, w.ticker);
    const show = m => {
      name.value = m.name || w.name || ''; ticker.value = w.ticker; desc.value = m.description || ''; image = m.image || null; drawPv();
      if (image) picBox.replaceWith(el('img', {class: 'pic big', src: image, alt: ''}));
    };
    if (w.old) show(oldLaunch().meta);
    else { show({}); api('/api/launch?user=' + S.me.user).then(({launch: f}) => { if (f) show(f.meta); }).catch(() => {}); }
    const drop = guard(async () => {
      if (w.old) localStorage.removeItem(oldLaunchKey());
      else await api('/api/launch_drop', await signRequest({cmd: 'launch_drop'}, S.sk, nonce()));
      S.launch.note = S.launch.error = '';
      await loadMe(); await route();
    });
    S.launch.draw = () => {
      const now = waitingLaunch();
      if (!now) { S.launch.draw = null; if (location.hash.startsWith('#/create')) route(); return; }
      note.textContent = S.launch.note || launchWaits(now);
      const late = now.t && Date.now() - now.t > 2 * 3600e3;
      trouble.replaceChildren(...[
        S.launch.error ? el('div', {class: 'flag cap', style: 'margin-top:.8rem'}, 'Not opened yet: ' + S.launch.error.replace(/^refused: /, '')) : null,
        S.launch.error || late ? el('div', {class: 'acts', style: 'margin-top:.8rem'}, lnk('Drop this launch and start over', drop)) : null].filter(Boolean));
    };
    S.launch.draw();
    return sec('Launching $' + w.ticker,
      el('div', {class: 'preview', style: 'margin:.6rem 0 1rem'}, picBox,
        el('div', {}, el('div', {class: 'name'}, w.name), el('div', {class: 'cap dim'}, '$' + w.ticker + (w.first ? ', first buy ' + sats(w.first) : '')))),
      note,
      el('div', {class: 'acts', style: 'margin-top:.8rem'}, el('span', {class: 'cap dim'}, 'Token on Bitcoin'), txLink(w.txid)),
      el('p', {class: 'note'}, 'The network cost is already paid from your balance. ' + (w.first ? 'Your first buy is charged only when the market opens. ' : '') + 'You can start another coin once this one is live.'),
      trouble);
  }
  const w = waitingLaunch();
  root.append(
    head(el('h1', {}, 'Create a coin'),
      el('p', {}, 'One step. The coin is issued as an RGB asset on Bitcoin and its whole supply goes into a market inside the enclave.')),
    el('div', {class: 'cols form'},
      w ? pendingCard(w) : formSec,
      el('div', {},
        sec('Preview', pv),
        sec('Terms', dl([['Supply', nf.format(S.info.supply)], ['Starting market cap', money(S.info.start_cap)], ['Trading fee', '1%'], ['You earn', '0.5% of every trade'],
          ['Enclave earns', S.info.buyback ? '0.5% of every trade, half of it buys back and burns its own coin' : '0.5% of every trade'], ['Cost to create', 'about ' + sats(S.info.launch_fee ?? 0) + ' (network cost)']]),
          el('p', {class: 'note'}, 'The creator gets no free coins. Sells are paid only from sats that buyers put in, so the market can never owe more than it holds.')))));
  if (w) launchStep();
}
function toImage(f, size = 128) {
  return new Promise((ok, bad) => {
    const img = new Image();
    img.onload = () => {
      const cv = Object.assign(document.createElement('canvas'), {width: size, height: size});
      const s = Math.min(img.width, img.height);
      cv.getContext('2d').drawImage(img, (img.width - s) / 2, (img.height - s) / 2, s, s, 0, 0, size, size);
      ok(cv.toDataURL('image/webp', 0.86));
      URL.revokeObjectURL(img.src);
    };
    img.onerror = () => bad(new Error('Could not read that picture'));
    img.src = URL.createObjectURL(f);
  });
}

const HRP = {regtest: 'bcrt', signet: 'tb', testnet: 'tb', testnet4: 'tb', bitcoin: 'bc', mainnet: 'bc'};
// the enclave's own size bound (vsize_bound): 11 + 68 per input + each output's size
const outSize = script => 8 + 1 + script.length / 2;
async function viewWallet(root) {
  if (!signedIn()) {
    root.append(
      head(el('h1', {}, 'Wallet'), el('p', {}, 'Sign in to see your balance, deposit and withdraw.')),
      el('div', {class: 'cols form'},
        sec('Sign in',
          el('p', {class: 'note', style: 'margin-top:.6rem'}, 'Your UniSat wallet opens your Enclave account. The same wallet opens the same account on any device, so there is nothing to back up.'),
          el('button', {class: 'btn neon full', style: 'margin-top:1rem', onclick: guard(signInUnisat)}, 'Sign in with UniSat', arrow()))));
    return;
  }
  let rate = 2;
  const balBig = el('h1', {class: 'num'});
  const addr = el('div', {class: 'addr lg'});
  const to = el('input', {placeholder: HRP[S.info.network] + '1...'});
  const amt = el('input', {inputmode: 'numeric', placeholder: '0'});
  const est = el('p', {class: 'note'});
  const rates = el('div', {class: 'rates'});
  const custom = el('input', {inputmode: 'numeric', placeholder: 'Or type sat/vB', style: 'font-size:.9rem', oninput: e => { e.target.value = e.target.value.replace(/[^0-9]/g, ''); if (e.target.value) { rate = Number(e.target.value); drawRates(); } }});
  const acts = el('div'), holds = el('div'), made = el('div'), waitBox = el('div');
  const keyBox = el('div');
  const locked = el('p', {class: 'note', hidden: true}), ordersBox = el('div');
  let ordersKey = null;
  function drawOrders() {
    const open = S.me.orders ?? [];
    const held = open.filter(o => o.side === 'buy').reduce((a, o) => a + Number(o.amount), 0);
    locked.hidden = !open.length;
    locked.textContent = `Plus ${sats(held)} held in ${open.length} open order${open.length === 1 ? '' : 's'}${open.some(o => o.side === 'sell') ? ', and coins waiting to sell' : ''}.`;
    // redraw only on a change, so a Cancel button never moves under the pointer
    const key = JSON.stringify(open);
    if (key === ordersKey) return;
    ordersKey = key;
    ordersBox.replaceChildren(open.length ? sec('Open orders', el('table', {},
      el('tr', {}, el('th', {}, 'Coin'), el('th', {}, 'Side'), el('th', {class: 'r'}, 'Held'), el('th', {class: 'r'}, 'At cap'), el('th', {})),
      open.map(o => el('tr', {}, el('td', {}, el('a', {class: 'cap', href: '#/coin/' + o.contract}, '$' + (o.ticker ?? '?'))),
        el('td', {class: 'cap ' + (o.side === 'buy' ? 'up' : 'down')}, o.side),
        el('td', {class: 'fig'}, o.side === 'buy' ? compact(o.amount) + ' sats' : compact(o.amount)),
        el('td', {class: 'fig'}, (o.side === 'buy' ? '\u2264 ' : '\u2265 ') + (usd(o.cap) ?? compact(o.cap))),
        el('td', {class: 'r'}, lnk('Cancel', guard(async () => {
          const r = await send({cmd: 'ex_cancel', id: o.id});
          toast('Order cancelled: ' + (r.side === 'buy' ? sats(r.returned) : nf.format(r.returned) + ' $' + (o.ticker ?? '')) + ' back');
          await S.tick?.();
        }))))))) : '');
  }
  function feeFor(r) {
    let script = '0014' + '00'.repeat(20);
    try { if (to.value.trim()) script = addressScript(to.value, HRP[S.info.network]); } catch {}
    return r * (11 + 68 * 2 + outSize(script) + 31);
  }
  function drawRates() {
    rates.replaceChildren(...[[1, 'Slow'], [2, 'Normal'], [10, 'Fast'], [25, 'Urgent']].map(([r, t]) =>
      el('button', {class: 'cap' + (r === rate ? ' on' : ''), onclick: () => { rate = r; custom.value = ''; drawRates(); }}, el('span', {}, t), el('span', {class: 'dim'}, r + ' sat/vB'))));
    est.textContent = `Network fee about ${sats(feeFor(rate))} at ${rate} sat/vB, paid from your balance. The enclave works out the exact fee and signs it.`;
    drawTokEst();
  }
  to.oninput = () => { wCheck.replaceChildren(); drawRates(); };
  amt.oninput = () => { amt.value = amt.value.replace(/[^0-9]/g, ''); wCheck.replaceChildren(); };
  const max = lnk('Use all', () => { amt.value = String(Math.max(0, Number(S.me.sats) - feeFor(rate))); wCheck.replaceChildren(); });
  // step 1 shows amount, fee, total and the address to check; step 2 sends
  const wCheck = el('div');
  const withdraw = el('button', {class: 'btn neon full', onclick: guard(async () => {
    const dest = to.value.trim();
    if (!dest) throw new Error('Enter the address to send to');
    const script = addressScript(dest, HRP[S.info.network]);
    const n = Number(amt.value.replace(/[^0-9]/g, ''));
    if (!n) throw new Error('Enter an amount');
    const fee = feeFor(rate);
    if (n + fee > Number(S.me.sats)) throw new Error(`Your balance is ${sats(S.me.sats)}: ${sats(n)} plus about ${sats(fee)} network fee does not fit. Tap Use all.`);
    const own = dest === localStorage.getItem('enclave.wallet');
    const go = el('button', {class: 'btn neon', onclick: guard(async () => {
      go.disabled = true;
      try {
        const r = await send({cmd: 'ex_withdraw_btc', sats: n, script, fee_rate: rate}, {to: dest});
        toast(`Sent ${sats(r.sats)}, fee ${sats(r.fee)} (${r.fee_rate} sat/vB)`);
        amt.value = ''; wCheck.replaceChildren();
        await S.tick?.();
      } finally { go.disabled = false; }
    })}, 'Confirm withdrawal');
    wCheck.replaceChildren(el('div', {class: 'wcheck'},
      el('span', {class: 'cap dim'}, 'Check before you send'),
      dl([['Amount', sats(n)], ['Network fee, about', sats(fee) + ' at ' + rate + ' sat/vB'], ['Total from your balance', sats(n + fee)]]),
      el('div', {class: 'wto'}, el('span', {class: 'cap dim'}, 'To'), addrCheck(dest),
        el('span', {class: 'cap ' + (own ? 'dim' : 'neon')}, own ? 'The address you signed in with' : 'Not the address you signed in with')),
      own ? null : el('p', {class: 'note'}, 'Check it against the address in your own wallet, not one copied from your history. Look-alike addresses sneak in there.'),
      el('div', {class: 'acts', style: 'margin-top:1rem'}, go, lnk('Cancel', () => wCheck.replaceChildren()))));
  })}, 'Withdraw');

  // deposit straight from UniSat: it asks you to approve the payment and pays its own network fee
  const depAmt = el('input', {inputmode: 'numeric', placeholder: '50000', oninput: e => { e.target.value = e.target.value.replace(/[^0-9]/g, ''); }});
  const depBox = el('div');
  const drawDep = () => {
    const wal = localStorage.getItem('enclave.wallet');
    depBox.replaceChildren(...(wal && unisat()?.sendBitcoin ? [
      field('Amount in sats', depAmt),
      el('button', {class: 'btn line full', onclick: guard(async () => {
        const w = unisat(), n = Number(depAmt.value);
        if (!n) throw new Error('Enter an amount');
        if (n <= depFee()) throw new Error(`Send more than ${nf.format(depFee())} sats: that much of every deposit pays for moving it later.`);
        // a locked UniSat answers with no account: ask it to unlock (its own window opens)
        let [now] = await w.getAccounts();
        if (!now) {
          try { [now] = await w.requestAccounts(); } catch { now = null; }
          if (!now) throw new Error('UniSat is locked. Unlock it, then try again.');
        }
        if (now !== wal) throw new Error(`UniSat is on ${short(now)}, but you are signed in here with ${short(wal)}. Switch UniSat back to that account first.`);
        const txid = await w.sendBitcoin(depositAddress(), n);
        depAmt.value = '';
        toast(`Deposit of ${sats(n)} sent. It is credited after ${S.info.min_conf} confirmation${S.info.min_conf === 1 ? '' : 's'}.`);
        if (txid) S.lastDeposit = txid;
        await S.tick?.();
      })}, 'Send from UniSat', arrow())] : []));
  };

  // coins out to any RGB wallet (Iris, Bitmask, Tribe, ...): the user pastes a receive invoice
  const coinSel = el('select', {class: 'pick'});
  const invoice = el('textarea', {rows: 3, placeholder: 'rgb:...', style: 'font-size:.85rem;word-break:break-all'});
  const tokAmt = el('input', {inputmode: 'numeric', placeholder: 'Only if the invoice has none'});
  const tokEst = el('p', {class: 'note'});
  const drawTokEst = () => { tokEst.textContent = `Network fee about ${sats(rate * (11 + 68 * 3 + 43 * 3 + 43))} from your sats balance, at the rate picked under Withdraw.`; };
  const sendTok = el('button', {class: 'btn neon full', onclick: guard(async () => {
    const inv = invoice.value.trim();
    if (!inv.startsWith('rgb:')) throw new Error('Paste an RGB invoice from your wallet (it starts with rgb:)');
    if (!coinSel.value) throw new Error('You hold no coins yet');
    const req = {cmd: 'ex_withdraw_token', contract: coinSel.value, invoice: inv, fee_rate: rate};
    const n = Number(tokAmt.value.replace(/[^0-9]/g, ''));
    if (n) req.amount = n;
    const r = await send(req);
    toast(`Sent ${nf.format(r.amount)} coins to your RGB wallet, fee ${sats(r.fee_sats)}. The wallet shows them after it refreshes; they settle with the next block.`);
    invoice.value = ''; tokAmt.value = '';
    await S.tick?.();
  })}, 'Send coins');

  // coins in from any RGB wallet: the enclave makes an invoice to an address of this account
  const recvSel = el('select', {class: 'pick'});
  const recvAmt = el('input', {inputmode: 'numeric', placeholder: 'Optional'});
  const recvOut = el('div'), incoming = el('div');
  api('/api/coins').then(({coins}) => { recvSel.replaceChildren(...coins.map(c => el('option', {value: c.id}, '$' + c.ticker + ', ' + c.name))); drawRgb(); }).catch(() => {});
  const makeInv = el('button', {class: 'btn line full', onclick: guard(async () => {
    if (!recvSel.value) throw new Error('No coins on Enclave yet');
    const n = Number(recvAmt.value.replace(/[^0-9]/g, ''));
    const r = await api('/api/token_invoice', {user: S.me.user, contract: recvSel.value, amount: n || null});
    recvOut.replaceChildren(el('div', {class: 'addr', style: 'margin-top:1rem;word-break:break-all'}, r.invoice),
      el('div', {class: 'acts', style: 'margin-top:.6rem'}, lnk('Copy invoice', guard(() => copy(r.invoice)))),
      el('p', {class: 'note'}, 'Pay it from your RGB wallet under Send. One invoice, one transfer. Valid for 3 days.'));
    recvAmt.value = '';
    await S.tick?.();
  })}, 'Make invoice');
  // coins in and out of an RGB wallet, one box with two sides
  let rgbSide = 'out', rgbHeld = null;
  const rgbBox = el('section', {class: 'sec'});
  const outEmpty = el('p', {class: 'dim'}, 'You hold no coins yet. Buy some first, then send them to your RGB wallet here.');
  const drawRgb = () => {
    const held = (S.me?.holdings ?? []).length > 0, listed = recvSel.options.length > 0;
    rgbBox.replaceChildren(el('div', {class: 'rgbhead'}, el('span', {class: 'ttl'}, 'RGB wallet'),
      seg([['out', 'Send out'], ['in', 'Bring in']], rgbSide, k => { rgbSide = k; drawRgb(); })),
      ...(rgbSide === 'out'
        ? (held ? [field('Coin', coinSel), field('Invoice from your RGB wallet', invoice, null, 'div'), field('Amount', tokAmt), sendTok, tokEst,
            el('p', {class: 'note'}, 'In your RGB wallet tap Receive and paste its invoice here. Any wallet on RGB 0.11.1 works.')] : [outEmpty])
        : (listed ? [field('Coin', recvSel), field('Amount', recvAmt), makeInv, recvOut, incoming,
            el('p', {class: 'note'}, `Credited after ${S.info.min_conf} confirmation${S.info.min_conf === 1 ? '' : 's'}. Only coins that trade on Enclave are accepted.`)]
          : [el('p', {class: 'dim'}, 'No coins on Enclave yet.')])));
  };
  const STATUS = {waiting: 'Waiting for your wallet', sent: 'On its way, waiting for a block', credited: 'Credited', refused: 'Refused', expired: 'Expired'};

  root.append(
    head(el('div', {}, balBig, locked),
      el('p', {}, 'Your balance, held by the enclave on Bitcoin. Only a command signed by your key can move it.'),
      S.info.faucet ? el('div', {class: 'acts'}, el('button', {class: 'btn neon', onclick: guard(async () => {
        const f = await api('/api/faucet', {user: S.me.user}); await claim(f.outpoint); await S.tick?.();
      })}, 'Get ' + compact(S.info.faucet_sats) + ' test sats')) : null),
    el('div', {class: 'cols'},
      el('div', {},
        sec('Deposit', addr,
          el('div', {class: 'acts', style: 'margin:.7rem 0 1.4rem'}, lnk('Copy address', guard(() => copy(depositAddress())))),
          depBox, waitBox,
          el('p', {class: 'note'}, `Send BTC to this address from any wallet. After ${S.info.min_conf} confirmation${S.info.min_conf === 1 ? '' : 's'} this page credits it to your balance with your signature. ${depFee() ? `Each deposit pays ${nf.format(depFee())} sats toward the network cost of moving it later, so send more than that.` : 'Any amount counts, no minimum.'} The address belongs to the enclave, made for your key only.`)),
        sec('Withdraw',
          field('To address', to), field('Amount in sats', amt, max), field('Network fee', el('div', {}, rates, custom), null, 'div'),
          withdraw, est, wCheck),
        rgbBox),
      el('div', {}, sec('Coins', holds), ordersBox, sec('Activity', acts), sec('Coins you created', made), sec('Account', keyBox))));

  function drawKey() {
    const wal = localStorage.getItem('enclave.wallet');
    keyBox.replaceChildren(
      dl([['UniSat address', wal], ['Account key', S.me.user]], 'wide'),
      el('div', {class: 'acts', style: 'margin-top:.9rem'}, el('a', {class: 'lnk', href: '#/u/' + S.me.user}, 'Your profile'), lnk('Sign out', () => signOut())));
  }

  S.tick = async () => {
    await loadMe();
    balBig.replaceChildren(nf.format(Number(S.me.sats)), el('small', {}, 'sats' + (usd(S.me.sats) ? ', about ' + usd(S.me.sats) : '')));
    waitBox.replaceChildren(...S.me.waiting.map(w => el('div', {class: 'flag cap'}, w.sats <= depFee() ? `${sats(w.sats)} arrived, too small to credit (every deposit pays ${nf.format(depFee())} sats)`
      : S.claimErr[w.outpoint] && w.confirmations >= S.info.min_conf ? `${sats(w.sats)} confirmed but not credited yet: ${S.claimErr[w.outpoint]}`
      : w.confirmations ? `Incoming ${sats(w.sats)}, ${Math.min(w.confirmations, S.info.min_conf)} of ${S.info.min_conf} confirmations`
      : `Incoming ${sats(w.sats)}, seen on the network, waiting for its first block`)));
    addr.textContent = S.me.watched ? S.me.address : 'Getting your deposit address ready';
    const wal = localStorage.getItem('enclave.wallet');
    if (wal && !to.value && document.activeElement !== to) { to.value = wal; drawRates(); }
    if (!depBox.contains(document.activeElement)) drawDep();
    drawOrders();
    const heldNow = S.me.holdings.length > 0;
    if (heldNow !== rgbHeld && !rgbBox.contains(document.activeElement)) { rgbHeld = heldNow; drawRgb(); }
    incoming.replaceChildren(...(S.me.incoming || []).filter(x => x.status !== 'expired').slice(0, 5).map(x =>
      el('div', {class: 'flag cap' + (x.status === 'refused' ? '' : ' dim'), style: 'margin-top:.6rem'},
        `${STATUS[x.status] || x.status}${x.tokens ? ', ' + nf.format(x.tokens) + ' coins' : ''}${x.reason ? ': ' + x.reason.replace(/^refused: /, '') : ''}`)));
    if (document.activeElement !== coinSel) {
      const keep = coinSel.value;
      coinSel.replaceChildren(...S.me.holdings.map(h => el('option', {value: h.coin.id}, `$${h.coin.ticker}, ${nf.format(h.tokens)} held`)));
      if (keep && S.me.holdings.some(h => h.coin.id === keep)) coinSel.value = keep;
    }
    holds.replaceChildren(S.me.holdings.length ? el('table', {},
      el('tr', {}, el('th', {}, 'Coin'), el('th', {class: 'r'}, 'Holding'), el('th', {class: 'r'}, 'Sells for about')),
      S.me.holdings.map(h => el('tr', {}, el('td', {}, el('a', {class: 'cap', href: '#/coin/' + h.coin.id, style: 'display:flex;gap:.6rem;align-items:center'}, pic(h.coin, 'sm'), '$' + h.coin.ticker)),
        el('td', {class: 'fig'}, nf.format(h.tokens)), el('td', {class: 'fig'}, (v => [sats(v), usd(v) ? el('span', {class: 'sub'}, usd(v)) : null])(quoteSell(h.coin, h.tokens).sats)))))
      : el('p', {class: 'dim'}, 'No coins yet.'));
    made.replaceChildren(S.me.created.length ? el('table', {},
      el('tr', {}, el('th', {}, 'Coin'), el('th', {class: 'r'}, 'Market cap'), el('th', {class: 'r'}, 'Fees earned')),
      S.me.created.map(c => el('tr', {}, el('td', {}, el('a', {class: 'cap', href: '#/coin/' + c.id}, '$' + c.ticker)), el('td', {class: 'fig'}, stack(c.mcap)), el('td', {class: 'fig neon'}, sats(c.creator_fees)))))
      : el('p', {class: 'dim'}, 'None yet. ', el('a', {href: '#/create', class: 'neon'}, 'Create one.')));
    // the table is redrawn every few seconds: not while a fee is being picked, and the pick is kept
    if (acts.contains(document.activeElement) && document.activeElement.tagName === 'SELECT') return;
    S.bumpRates ||= {};
    const bumpRate = a => {
      const s = el('select', {onchange: () => { S.bumpRates[a.txid] = s.value; }}, [5, 10, 25, 50].map(r => el('option', {value: r}, r + ' sat/vB')));
      s.value = S.bumpRates[a.txid] || '5';
      return s;
    };
    if (acts.contains(document.activeElement) && document.activeElement.tagName === 'SELECT') return;   // a fee is being picked
    // deposits on their way lead the list: seen in the mempool or in a block, not credited yet
    const minc = S.info.min_conf;
    const seen = firstSeen(S.me.waiting);
    const coming = S.me.waiting.map(w => ({t: seen[w.outpoint], kind: 'deposit', sats: w.sats, txid: w.outpoint.split(':')[0], status: 'pending',
      label: w.sats <= depFee() ? 'too small to credit' : `${Math.min(w.confirmations, minc)} of ${minc} confirmation${minc === 1 ? '' : 's'}`}));
    const all = [...coming, ...S.me.activity];
    acts.replaceChildren(all.length ? paged('activity', all, 8, rows => el('table', {},
      el('tr', {}, el('th', {}, 'What'), el('th', {class: 'r'}, 'Sats'), el('th', {class: 'r'}, 'Fee'), el('th', {class: 'r'}, 'Status'), el('th', {class: 'r'}, 'When')),
      rows.map(a => ({...a, ...orderAct(a)})).map(a => el('tr', {},
        el('td', {class: 'cap'}, a.kind, a.txid ? txLink(a.txid) : null),
        el('td', {class: 'fig'}, a.sats != null ? nf.format(a.sats) : a.tokens != null ? nf.format(a.tokens) + ' coins' : ''),
        el('td', {class: 'fig dim'}, a.fee != null ? nf.format(a.fee) + (a.fee_rate ? ' @' + a.fee_rate : '') : ''),
        el('td', {class: 'fig'}, el('span', {class: 'cap status ' + (a.status || 'confirmed'), title: a.status === 'returned' ? 'An older version of this batch was mined first; the amount and fee are back in your balance' : ''}, a.status === 'returned' ? 'back in balance' : a.status === 'unknown' ? 'checking' : (a.label || a.status || 'credited')),
          a.status === 'pending' && (a.kind === 'withdrawal' || a.kind === 'token withdrawal') ? (sel => el('div', {class: 'acts', style: 'justify-content:flex-end;margin-top:.5rem;gap:.75rem'}, sel, lnk('Speed up', guard(async () => {
            const r = await send({cmd: 'ex_bump', txid: a.txid, fee_rate: Number(sel.value)});
            toast(`Sped up: ${sats(r.fee)} more, together ${(r.package_fee / r.package_vsize).toFixed(1)} sat/vB`);
            await S.tick?.();
          }), 'neon')))(bumpRate(a)) : null),
        el('td', {class: 'fig dim when'}, a.t ? ago(a.t) : '')))))
      : el('p', {class: 'dim'}, 'Nothing yet.'));
  };
  drawRates();
  await S.tick?.();
  drawKey();
}

async function viewReserves(root) {
  const verdict = el('div', {class: 'acts'}), facts = el('div', {class: 'row'}), body = el('div');
  root.append(
    head(el('h1', {}, 'Reserves'),
      el('p', {}, 'The enclave checks these numbers itself after every command and refuses to go on if they ever stop adding up. Every coin and every sat below sits on keys only the enclave holds.'),
      verdict),
    facts, body);
  S.tick = async () => {
    const r = await api('/api/reserves'), s = r.summary;
    const ok = s.sats_held >= s.sats_owed;
    // the hardware the enclave itself reports: a dstack app runs on Intel TDX, anything else signed is Nitro
    const tdx = String(r.status.kms_key || '').startsWith('dstack-app:');
    verdict.replaceChildren(...[el('span', {class: 'cap' + (ok ? '' : ' neon')}, ok ? 'Held covers everything owed' : 'Short'),
      S.info.signed ? el('a', {class: 'lnk', href: '/verify.html', target: '_blank'}, 'Check the attestation yourself') : null].filter(Boolean));
    facts.replaceChildren(cell('Held on chain', nf.format(s.sats_held), 'sats'), cell('Owed to users and markets', nf.format(s.sats_owed), 'sats'),
      cell('Surplus', nf.format(s.surplus_sats), 'sats'), cell('Accounts', s.users));
    body.replaceChildren(el('div', {class: 'cols', style: 'margin-top:.75rem'},
      el('div', {},
        sec('Coins', s.tokens.length ? el('table', {}, el('tr', {}, el('th', {}, 'Coin'), el('th', {class: 'r'}, 'Held'), el('th', {class: 'r'}, 'Owed'), el('th', {class: 'r'}, 'Check')),
          s.tokens.map(t => el('tr', {}, el('td', {class: 'cap'}, '$' + t.ticker), el('td', {class: 'fig'}, nf.format(t.tokens_held)), el('td', {class: 'fig'}, nf.format(t.tokens_owed)),
            el('td', {class: 'fig'}, el('span', {class: 'cap' + (t.tokens_held === t.tokens_owed ? '' : ' neon')}, t.tokens_held === t.tokens_owed ? 'Exact' : 'Off')))))
          : el('p', {class: 'dim'}, 'No coins yet.')),
        sec('Outputs on chain', paged('utxos', s.utxos, 10, rows => el('table', {}, el('tr', {}, el('th', {}, 'Outpoint'), el('th', {class: 'r'}, 'Sats'), el('th', {class: 'r'}, 'Coins')),
          rows.map(u => el('tr', {}, el('td', {class: 'cap'}, u.outpoint.slice(0, 16) + '..' + u.outpoint.slice(-4)), el('td', {class: 'fig'}, nf.format(u.sats)), el('td', {class: 'fig dim'}, u.tokens ? compact(u.tokens) : '')))), ['Previous', 'Next']))),
      el('div', {},
        sec('The enclave', dl([[tdx ? 'Code measurement' : 'Code measurement, PCR0', r.status.measurement || '?'],
          ['Runs in', !S.info.signed ? 'Local test mode on a laptop, no hardware signature' : tdx ? 'Intel TDX, attestation signed by Intel hardware' : 'AWS Nitro, attestation signed by AWS'],
          ['Epoch', r.status.epoch], ['Changes so far', nf.format(r.status.seq)], ['Withdrawals waiting for a block', s.pending_withdrawals], ['Platform fees earned', sats(r.platform_sats)],
          ...(S.info.heartbeat_fund ? [['Heartbeat fund', sats(S.info.heartbeat_fund.sats)], ['Fund address, anyone may top up', S.info.heartbeat_fund.address]] : [])], 'wide'),
          el('p', {class: 'note'}, 'Every few blocks after a change the enclave spends its anchor output again, so a copy of older books can never be started to undo trades. The fund pays those fees and can pay nothing else.'),
          S.info.signed ? null : el('p', {class: 'note'}, 'On the live site this section links to an attestation signed by the hardware that you can check yourself.')))));
  };
  await S.tick?.();
}

// ---------- chrome: tape, footer, router ----------
async function chrome() {
  try {
    S.info = await api('/api/info');
    S.names = await api('/api/names').catch(() => S.names);
    $('#chain').textContent = `${S.info.network}, block ${nf.format(S.info.height)}` + (S.info.mempool ? `, ${S.info.mempool} waiting` + (S.info.next_block_in != null ? `, next block in ${S.info.next_block_in}s` : '') : '');
    const {coins, recent} = await api('/api/coins');
    const by = Object.fromEntries(coins.map(c => [c.id, c]));
    $('#tape').replaceChildren(...(recent.length ? recent.slice(0, 14).map(t => el('a', {href: '#/coin/' + t.contract},
      el('span', {class: t.side === 'buy' ? 'up' : 'down'}, t.side), el('span', {}, compact(t.sats) + ' sats'), el('span', {}, '$' + (by[t.contract]?.ticker || t.ticker)), el('span', {}, who(t.user))))
      : [el('span', {}, 'No trades yet')]));
    const r = await api('/api/reserves');
    S.books = r.summary;
    $('#books').textContent = `Held ${sats(r.summary.sats_held)}, owed ${sats(r.summary.sats_owed)}. Checked inside the enclave after every command.`;
  } catch (e) { $('#chain').textContent = 'server unreachable'; }
}

// the light pill behind the current page slides to it
function slide() {
  const on = $('nav a.on'), slab = $('nav .slab');
  slab.style.width = (on ? on.offsetWidth : 0) + 'px';
  if (on) slab.style.transform = `translateX(${on.offsetLeft}px)`;
}
window.addEventListener('resize', slide);
document.fonts?.ready.then(slide);

async function route() {
  const h = location.hash.slice(1) || '/';
  const root = $('#view');
  root.replaceChildren();
  S.tick = null;
  S.launch.draw = null;
  if (S.at !== h) { for (const k in PAGES) delete PAGES[k]; S.at = h; }
  const [, page, arg] = h.split('/');
  document.querySelectorAll('nav a').forEach(a => a.classList.toggle('on', a.dataset.nav === ({'': 'coins', coin: 'coins'}[page] ?? page) && (page !== 'u' || arg === S.me?.user)));
  slide();
  try {
    if (!page) await viewBoard(root);
    else if (page === 'coin') await viewCoin(root, decodeURIComponent(arg));
    else if (page === 'create') await viewCreate(root);
    else if (page === 'wallet') await viewWallet(root);
    else if (page === 'reserves') await viewReserves(root);
    else if (page === 'u') await viewUser(root, decodeURIComponent(arg || ''));
    else root.append(el('div', {class: 'empty'}, 'Nothing here. ', el('a', {href: '#/', class: 'neon'}, 'Back to coins.')));
  } catch (e) {
    root.append(el('div', {class: 'empty'}, cleanErr(e)));
  }
  window.scrollTo(0, 0);
}

loadKey();
await chrome();
watchUnisat();
$('#login').onclick = guard(signInUnisat);
await loadMe().catch(() => {});
window.addEventListener('hashchange', route);
await route();
setInterval(async () => {
  if (document.hidden) return;
  try { await S.tick?.(); } catch {}
  chrome();
}, 4000);
// a coin waiting for its block: looked at every 10 seconds, hidden tab or not
launchStep();
setInterval(launchStep, 10000);
