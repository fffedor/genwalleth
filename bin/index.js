#!/usr/bin/env node
'use strict';

const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
const { randomBytes } = require('node:crypto');
const { parseArgs } = require('node:util');
const os = require('node:os');
const { keccak256 } = require('js-sha3');
const secp256k1 = require('secp256k1');

const CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const randomPrivateKey = () => {
  for (;;) {
    const key = randomBytes(32);
    if (secp256k1.privateKeyVerify(key)) return key;
  }
};

const publicKeyOf = (privKey) => secp256k1.publicKeyCreate(privKey, false);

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

const runWorker = ({ pattern, caseSensitive, matchPrefix, stopFlag }) => {
  const BATCH_SIZE = 1000;
  const lower = pattern.toLowerCase();
  const fits = (s, p) => (matchPrefix ? s.startsWith(p) : s.endsWith(p));
  const matches = (addrHex) =>
    fits(addrHex, lower) && (!caseSensitive || fits(toChecksum(addrHex), pattern));

  const G = publicKeyOf(Buffer.from('01'.padStart(64, '0'), 'hex'));
  const base = randomPrivateKey();
  let pubKey = publicKeyOf(base);
  let offset = 0;
  let unreported = 0;

  for (;;) {
    unreported++;
    if (matches(addressOf(pubKey))) {
      const scalar = (BigInt('0x' + base.toString('hex')) + BigInt(offset)) % CURVE_ORDER;
      const privKey = Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex');
      if (!publicKeyOf(privKey).every((b, i) => b === pubKey[i])) {
        throw new Error('Self-check failed: private key does not match the address');
      }
      parentPort.postMessage({ attempts: unreported, wallet: toWallet(privKey, pubKey) });
      return;
    }
    pubKey = secp256k1.publicKeyCombine([pubKey, G], false);
    offset++;
    if (unreported === BATCH_SIZE) {
      if (Atomics.load(stopFlag, 0)) return;
      parentPort.postMessage({ attempts: unreported });
      unreported = 0;
    }
  }
};

const c = (code, text) => `\x1b[${code}m${text}\x1b[0m`;
const fail = (message) => {
  console.error(`${c(31, 'Error:')} ${message}`);
  process.exit(1);
};

const HELP = `Usage: genwalleth -i <pattern> [options]

Options:
  -i, --input      Hex pattern (0-9, A-F); empty = random wallet
  -p, --prefix     Match at start (suffix by default)
  -s, --sensitive  Case sensitive (matches the EIP-55 checksum casing)
  -t, --threads    Number of threads (default: all cores)
  -j, --json       JSON output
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
        help: { type: 'boolean', short: 'h', default: false },
      },
    }));
  } catch (err) {
    fail(err.message);
  }
  if (values.help) {
    console.log(HELP);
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
  const stop = (code) => {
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
    stop(130);
    console.error(c(33, 'Search cancelled.'));
  });

  let found = false;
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
      if (found) return;
      attempts += delta;
      if (!wallet) return;
      found = true;
      stop(0);
      report(wallet, attempts, options.threads);
    });
    worker.on('error', (err) => {
      if (found) return;
      stop(1);
      console.error(`${c(31, 'Worker error:')} ${err.message}`);
    });
  }
};

if (isMainThread) runMain();
else runWorker(workerData);
