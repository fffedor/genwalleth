#!/usr/bin/env node
'use strict';

const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
const { randomBytes } = require('node:crypto');
const { parseArgs } = require('node:util');
const os = require('node:os');
const { keccak256 } = require('js-sha3');
const { createKeccak } = require('hash-wasm');
const { secp256k1 } = require('@noble/curves/secp256k1.js');

const CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const randomPrivateKey = () => {
  for (;;) {
    const key = randomBytes(32);
    if (secp256k1.utils.isValidSecretKey(key)) return key;
  }
};

const publicKeyOf = (privKey) => secp256k1.getPublicKey(privKey, false);

const addressOf = (pubKey) =>
  Buffer.from(keccak256.arrayBuffer(pubKey.subarray(1)), 12, 20).toString('hex');

const toChecksum = (addrHex) => {
  const hash = keccak256(addrHex);
  let out = '';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? addrHex[i].toUpperCase() : addrHex[i];
  }
  return out;
};

const toWallet = (privKey, pubKey) => ({
  address: '0x' + toChecksum(addressOf(pubKey)),
  privateKey: Buffer.from(privKey).toString('hex'),
  publicKey: Buffer.from(pubKey.subarray(1)).toString('hex'),
});

const FIELD_PRIME = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const HALF_BATCH = 512;
const BATCH_SIZE = 2 * HALF_BATCH + 1;

const mod = (a) => {
  const r = a % FIELD_PRIME;
  return r < 0n ? r + FIELD_PRIME : r;
};

const invert = (a) => {
  let result = 1n;
  let base = a;
  for (let e = FIELD_PRIME - 2n; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * base) % FIELD_PRIME;
    base = (base * base) % FIELD_PRIME;
  }
  return result;
};

const hex64 = (n) => n.toString(16).padStart(64, '0');
const keyOf = (scalar) => Buffer.from(hex64(((scalar % CURVE_ORDER) + CURVE_ORDER) % CURVE_ORDER), 'hex');
const pointOf = (privKey) => {
  const pub = Buffer.from(publicKeyOf(privKey)).toString('hex');
  return { x: BigInt('0x' + pub.slice(2, 66)), y: BigInt('0x' + pub.slice(66)) };
};

const addPoints = (p, q) => {
  const slope = ((q.y - p.y) * invert(mod(q.x - p.x))) % FIELD_PRIME;
  const x = mod(slope * slope - p.x - q.x);
  return { x, y: mod(slope * (p.x - x) - p.y) };
};

const runWorker = async ({ pattern, caseSensitive, matchPrefix, stopFlag }) => {
  const fits = (s, p) => (matchPrefix ? s.startsWith(p) : s.endsWith(p));
  const nibbles = [...pattern.toLowerCase()].map((ch) => parseInt(ch, 16));
  const first = matchPrefix ? 0 : 40 - nibbles.length;
  const raw = Buffer.alloc(64);
  const hasher = await createKeccak(256);

  const table = [pointOf(keyOf(1n)), pointOf(keyOf(2n))];
  while (table.length < HALF_BATCH) table.push(addPoints(table[table.length - 1], table[0]));
  const jump = pointOf(keyOf(BigInt(BATCH_SIZE)));
  const dens = new Array(HALF_BATCH + 1);
  const prefix = new Array(HALF_BATCH + 1);
  const inv = new Array(HALF_BATCH + 1);

  const base = BigInt('0x' + randomPrivateKey().toString('hex'));
  let { x: cx, y: cy } = pointOf(keyOf(base));
  let offset = 0;
  let unreported = 0;

  const check = (x, y, delta) => {
    unreported++;
    raw.write(hex64(x), 0, 'hex');
    raw.write(hex64(y), 32, 'hex');
    const hash = hasher.init().update(raw).digest('binary');
    for (let j = 0; j < nibbles.length; j++) {
      const pos = first + j;
      const byte = hash[12 + (pos >> 1)];
      if ((pos & 1 ? byte & 15 : byte >> 4) !== nibbles[j]) return false;
    }
    const privKey = keyOf(base + BigInt(delta));
    const wallet = toWallet(privKey, publicKeyOf(privKey));
    const address = wallet.address.slice(2);
    if (!fits(address.toLowerCase(), pattern.toLowerCase())) {
      throw new Error('Self-check failed: private key does not match the address');
    }
    if (caseSensitive && !fits(address, pattern)) return false;
    parentPort.postMessage({ attempts: unreported, wallet });
    return true;
  };

  for (;;) {
    if (check(cx, cy, offset)) return;

    let acc = 1n;
    for (let i = 0; i <= HALF_BATCH; i++) {
      dens[i] = mod((i < HALF_BATCH ? table[i].x : jump.x) - cx);
      prefix[i] = acc;
      acc = (acc * dens[i]) % FIELD_PRIME;
    }
    let invAcc = invert(acc);
    for (let i = HALF_BATCH; i >= 0; i--) {
      inv[i] = (invAcc * prefix[i]) % FIELD_PRIME;
      invAcc = (invAcc * dens[i]) % FIELD_PRIME;
    }

    for (let i = 0; i < HALF_BATCH; i++) {
      const { x: tx, y: ty } = table[i];
      for (const sign of [1, -1]) {
        const slope = ((sign === 1 ? ty - cy : -ty - cy) * inv[i]) % FIELD_PRIME;
        const x = mod(slope * slope - cx - tx);
        const y = mod(slope * (cx - x) - cy);
        if (check(x, y, offset + sign * (i + 1))) return;
      }
    }

    const slope = ((jump.y - cy) * inv[HALF_BATCH]) % FIELD_PRIME;
    const nx = mod(slope * slope - cx - jump.x);
    cy = mod(slope * (cx - nx) - cy);
    cx = nx;
    offset += BATCH_SIZE;

    if (Atomics.load(stopFlag, 0)) return;
    parentPort.postMessage({ attempts: unreported });
    unreported = 0;
  }
};

const c = (code, text) => `\x1b[${code}m${text}\x1b[0m`;
const fail = (message) => {
  console.error(`${c(31, 'Error:')} ${message}`);
  process.exit(1);
};

const help = (version) => `genwalleth v${version}

Usage: genwalleth -i <pattern> [options]

Options:
  -i, --input      Hex pattern (0-9, A-F); empty = random wallet
  -p, --prefix     Match at start (suffix by default)
  -s, --sensitive  Case sensitive (matches the EIP-55 checksum casing)
  -t, --threads    Number of threads (default: all cores)
  -j, --json       JSON output
  -v, --version    Show version
  -h, --help       Show help

Examples:
  genwalleth -i dead          Find address ending with "dead"
  genwalleth -i cafe -p -t 8  Starting with "cafe", 8 threads`;

const parseOptions = () => {
  const cores = os.availableParallelism();
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        input: { type: 'string', short: 'i', default: '' },
        prefix: { type: 'boolean', short: 'p', default: false },
        sensitive: { type: 'boolean', short: 's', default: false },
        threads: { type: 'string', short: 't', default: String(cores) },
        json: { type: 'boolean', short: 'j', default: false },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    }));
  } catch (err) {
    fail(err.message);
  }
  if (values.help || values.version) {
    const { version } = require('../package.json');
    console.log(values.help ? help(version) : version);
    process.exit(0);
  }

  const pattern = values.input.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{0,40}$/.test(pattern)) fail('Input must be up to 40 hex characters (0-9, A-F)');

  const threads = Number(values.threads);
  if (!Number.isInteger(threads) || threads < 1) fail('Threads must be a positive integer');

  return { ...values, pattern, threads: Math.min(threads, cores) };
};

const expectedAttempts = (pattern, caseSensitive) =>
  16 ** pattern.length * (caseSensitive ? 2 ** pattern.replace(/\d/g, '').length : 1);

const runMain = () => {
  const options = parseOptions();
  const startedAt = process.hrtime.bigint();
  const elapsed = () => Number(process.hrtime.bigint() - startedAt) / 1e9;
  const showProgress = !options.json && process.stderr.isTTY;
  const clearLine = () => showProgress && process.stderr.write('\r\x1b[K');

  const report = (wallet, attempts, threads) => {
    clearLine();
    const executionTime = elapsed().toFixed(2);
    if (options.json) {
      console.log(JSON.stringify({ ...wallet, attempts, executionTime, threads }));
      return;
    }
    const row = (label, value, color = 32) => `${c(36, `* ${label}:`)} ${c(color, value)}`;
    console.log([
      row('Address', wallet.address, 33),
      row('Private key', wallet.privateKey),
      row('Attempts', attempts.toLocaleString()),
      row('Threads used', threads),
      row('Execution time', `${executionTime}s`),
    ].join('\n'));
  };

  if (!options.pattern) {
    const privKey = randomPrivateKey();
    report(toWallet(privKey, publicKeyOf(privKey)), 1, 1);
    return;
  }

  const expected = expectedAttempts(options.pattern, options.sensitive);
  if (expected > 16 ** 6) {
    console.error(`${c(33, 'Warning:')} ~${expected.toLocaleString()} attempts on average.\n`);
  }

  const stopFlag = new Int32Array(new SharedArrayBuffer(4));
  let attempts = 0;
  let done = false;
  const stop = (code) => {
    done = true;
    Atomics.store(stopFlag, 0, 1);
    clearInterval(timer);
    clearLine();
    process.exitCode = code;
  };

  const timer = setInterval(() => {
    if (!showProgress) return;
    const cell = (label, value) => `${c(36, `${label}:`)} ${c(32, value)}`;
    process.stderr.write('\r\x1b[K' + [
      cell('Attempts', attempts.toLocaleString()),
      cell('Rate', `${Math.round(attempts / elapsed()).toLocaleString()}/s`),
      cell('Threads', options.threads),
      cell('Time', `${elapsed().toFixed(2)}s`),
      c(2, 'Ctrl+C to exit'),
    ].join(c(2, ' | ')));
  }, 100);

  process.on('SIGINT', () => {
    if (done) return;
    stop(130);
    console.error(c(33, 'Search cancelled.'));
  });

  for (let i = 0; i < options.threads; i++) {
    const worker = new Worker(__filename, {
      workerData: {
        pattern: options.pattern,
        caseSensitive: options.sensitive,
        matchPrefix: options.prefix,
        stopFlag,
      },
    });
    worker.on('message', ({ attempts: delta, wallet }) => {
      if (done) return;
      attempts += delta;
      if (!wallet) return;
      stop(0);
      report(wallet, attempts, options.threads);
    });
    worker.on('error', (err) => {
      if (done) return;
      stop(1);
      console.error(`${c(31, 'Worker error:')} ${err.message}`);
    });
    worker.on('exit', () => {
      if (done) return;
      stop(1);
      console.error(`${c(31, 'Worker error:')} worker exited unexpectedly`);
    });
  }
};

if (isMainThread) runMain();
else runWorker(workerData);
