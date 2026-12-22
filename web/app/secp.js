// Account keys and signatures for the Enclave app, in the browser. No dependencies.
// The key never leaves this page: commands are signed here and the enclave checks the signature.
// secp256k1 ECDSA (low-S, compact 64-byte), sha256 from WebCrypto, bech32/bech32m addresses.
const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n, 1n];

const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
function inv(a, m = P) {
  let [x, y, u, v] = [mod(a, m), m, 1n, 0n];
  while (x !== 0n) { const q = y / x; [x, y] = [y - q * x, x]; [u, v] = [v - q * u, u]; }
  return mod(v, m);
}
function dbl([X, Y, Z]) {
  if (Y === 0n) return [0n, 1n, 0n];
  const YY = mod(Y * Y), S = mod(4n * X * YY), M = mod(3n * X * X);
  const X3 = mod(M * M - 2n * S);
  return [X3, mod(M * (S - X3) - 8n * YY * YY), mod(2n * Y * Z)];
}
function add(p, q) {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  const Z1Z1 = mod(Z1 * Z1), Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2), U2 = mod(X2 * Z1Z1), S1 = mod(Y1 * Z2 * Z2Z2), S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) return S1 === S2 ? dbl(p) : [0n, 1n, 0n];
  const H = mod(U2 - U1), R = mod(S2 - S1), HH = mod(H * H), HHH = mod(H * HH), V = mod(U1 * HH);
  const X3 = mod(R * R - HHH - 2n * V);
  return [X3, mod(R * (V - X3) - S1 * HHH), mod(Z1 * Z2 * H)];
}
function mul(k, p = G) {
  let r = [0n, 1n, 0n];
  for (let i = BigInt(k.toString(2).length - 1); i >= 0n; i--) {
    r = dbl(r);
    if ((k >> i) & 1n) r = add(r, p);
  }
  return r;
}
function affine([X, Y, Z]) {
  const zi = inv(Z), zi2 = mod(zi * zi);
  return [mod(X * zi2), mod(Y * zi2 * zi)];
}

export const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
export const unhex = h => new Uint8Array(h.match(/../g)?.map(x => parseInt(x, 16)) ?? []);
const num = b => BigInt('0x' + (hex(b) || '0'));
const be32 = n => n.toString(16).padStart(64, '0');
function randomScalar() {
  for (;;) { const d = num(crypto.getRandomValues(new Uint8Array(32))); if (d > 0n && d < N) return d; }
}

export const newKey = () => be32(randomScalar());
export function validKey(h) { if (!/^[0-9a-f]{64}$/.test(h)) return false; const d = BigInt('0x' + h); return d > 0n && d < N; }
export function publicKey(skHex) {
  const [x, y] = affine(mul(BigInt('0x' + skHex)));
  return (y % 2n ? '03' : '02') + be32(x);
}
export async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)); }

export function signHash(h, skHex) {
  const d = BigInt('0x' + skHex), z = mod(num(h), N);
  for (;;) {
    const k = randomScalar();
    const r = mod(affine(mul(k))[0], N);
    if (r === 0n) continue;
    let s = mod(inv(k, N) * (z + r * d), N);
    if (s === 0n) continue;
    if (s > N / 2n) s = N - s;
    return be32(r) + be32(s);
  }
}

// Exactly what the enclave signs over (util.rs ex_message): every field but "sig", sorted by
// name, one `name=json` line each, after a domain tag.
export async function exMessage(req) {
  const lines = Object.keys(req).filter(k => k !== 'sig').sort().map(k => `${k}=${JSON.stringify(req[k])}\n`);
  return sha256(new TextEncoder().encode('rgb-ex-v1\n' + lines.join('')));
}
export async function signRequest(req, skHex, nonce) {
  const r = {...req, nonce, user: publicKey(skHex)};
  r.sig = signHash(await exMessage(r), skHex);
  return r;
}

// ---- bech32 / bech32m (segwit addresses) -> output script hex ----
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) { const b = chk >> 25; chk = ((chk & 0x1ffffff) << 5) ^ v; for (let i = 0; i < 5; i++) if ((b >> i) & 1) chk ^= GEN[i]; }
  return chk;
}
const expand = hrp => [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
function convert(data, from, to) {
  let acc = 0, bits = 0; const out = [], maxv = (1 << to) - 1;
  for (const v of data) { acc = (acc << from) | v; bits += from; while (bits >= to) { bits -= to; out.push((acc >> bits) & maxv); } }
  if (bits >= from || ((acc << (to - bits)) & maxv)) return null;
  return out;
}
// Returns the script hex for a segwit address on the given hrp (bc, tb, bcrt), or throws.
export function addressScript(addr, hrp) {
  const a = addr.trim().toLowerCase();
  const pos = a.lastIndexOf('1');
  if (a !== addr.trim() && addr.trim() !== addr.trim().toUpperCase()) throw new Error('mixed case address');
  if (pos < 1 || a.slice(0, pos) !== hrp) throw new Error(`use a ${hrp}1... address`);
  const data = [...a.slice(pos + 1)].map(c => CHARSET.indexOf(c));
  if (data.length < 6 || data.includes(-1)) throw new Error('not a valid address');
  const c = polymod(expand(hrp).concat(data));
  const ver = data[0];
  if (!((ver === 0 && c === 1) || (ver > 0 && c === 0x2bc830a3))) throw new Error('address checksum is wrong');
  const prog = convert(data.slice(1, -6), 5, 8);
  if (!prog || prog.length < 2 || prog.length > 40 || ver > 16) throw new Error('not a valid address');
  if (ver === 0 && prog.length !== 20 && prog.length !== 32) throw new Error('not a valid address');
  return hex([ver === 0 ? 0 : 0x50 + ver, prog.length, ...prog]);
}
