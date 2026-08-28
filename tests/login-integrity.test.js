// Logic tests for the login-page signature verification branch matrix in
// src/web/login-integrity.js (environment / legacy / tamper). The real module
// runs in Node; globalThis.crypto and fetch are stubbed per case with a
// minimal noble-backed WebCrypto adapter, so what is under test is the
// failure-model classification, not the crypto engines themselves (those are
// covered by tests/engine.test.js and tests/integrity.test.js).

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { canonicalLoginParams, verifyLoginParams, SIG_TAMPER } from '../src/web/login-integrity.js';

// Same fixture as tests/integrity.test.js so both canonical implementations
// are locked to one byte-exact literal (cross-side alignment contract).
const loginParams = {
  salt: 'c2FsdA',
  challenge: 'Y2hhbGxlbmdl',
  preSessionId: 'pre-session-1',
  serverPub: 'server-public-key',
  cryptoOff: false,
  iterations: 100_000,
};

const CANONICAL_LITERAL =
  '{"v":1,"salt":"c2FsdA","challenge":"Y2hhbGxlbmdl","preSessionId":"pre-session-1","serverPub":"server-public-key","cryptoOff":false,"iterations":100000}';

// RFC 8410 Ed25519 SPKI: fixed 12-byte AlgorithmIdentifier + raw 32-byte key.
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const PUBLIC_KEY = Buffer.from(ed25519.getPublicKey(SEED));

const KEY_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  Buffer.concat([SPKI_PREFIX, PUBLIC_KEY]).toString('base64'),
  '-----END PUBLIC KEY-----',
].join('\n');

const KEY_DATA = { publicKeyPem: KEY_PEM, pubId: 'pub-id-1' };

// Precomputed once at module scope: noble's sign() needs
// crypto.getRandomValues (blinding), which must not depend on the per-case
// crypto stubs below.
const SIGNATURE = Buffer.from(ed25519.sign(Buffer.from(CANONICAL_LITERAL), SEED));
const getRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);

const keyEndpoint = () => Promise.resolve({ ok: true, json: async () => KEY_DATA });

function makeSubtle({ verifyResult, verifyThrows, importThrows } = {}) {
  return {
    importKey: async (_format, derBytes) => {
      if (importThrows) throw importThrows;
      const der = Buffer.from(derBytes);
      if (
        der.length !== SPKI_PREFIX.length + 32 ||
        !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)
      ) {
        throw Object.assign(new Error('malformed SPKI'), { name: 'DataError' });
      }
      return der.subarray(SPKI_PREFIX.length);
    },
    verify: async (_alg, publicKey, signature, data) => {
      if (verifyThrows) throw verifyThrows;
      if (verifyResult !== undefined) return verifyResult;
      return ed25519.verify(signature, data, publicKey);
    },
  };
}

function signedParams() {
  return { ...loginParams, sig: SIGNATURE.toString('base64'), sigAlg: 'ed25519', pubId: 'pub-id-1' };
}

/** Swap globalThis.crypto / fetch / console.info for one case; always restore. */
function installEnv({ cryptoValue, fetchImpl = keyEndpoint }) {
  const originalCrypto = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const originalFetch = globalThis.fetch;
  const originalInfo = console.info;
  const infos = [];
  console.info = (...args) => { infos.push(args.join(' ')); };
  Object.defineProperty(globalThis, 'crypto', {
    value: cryptoValue,
    configurable: true,
    writable: true,
  });
  globalThis.fetch = fetchImpl;
  return {
    infos,
    restore() {
      if (originalCrypto) Object.defineProperty(globalThis, 'crypto', originalCrypto);
      else delete globalThis.crypto;
      globalThis.fetch = originalFetch;
      console.info = originalInfo;
    },
  };
}

async function tamperOf(promise) {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error('expected a tamper error but verifyLoginParams resolved');
}

describe('login-integrity failure model', () => {
  test('client canonicalLoginParams emits the shared byte-exact literal (server lock in integrity.test.js)', () => {
    assert.equal(canonicalLoginParams(loginParams), CANONICAL_LITERAL);
  });

  test('valid signature over unmodified params verifies without diagnostics', async () => {
    const env = installEnv({ cryptoValue: { subtle: makeSubtle(), getRandomValues } });
    try {
      const result = await verifyLoginParams(signedParams());
      assert.deepEqual(result, { verified: true, legacy: false });
      assert.equal(env.infos.length, 0);
    } finally {
      env.restore();
    }
  });

  test('every canonical-field mutation aborts with SIG_TAMPER', async () => {
    for (const field of Object.keys(loginParams)) {
      const mutated = {
        ...signedParams(),
        [field]: field === 'iterations'
          ? loginParams.iterations + 1
          : field === 'cryptoOff'
            ? !loginParams.cryptoOff
            : `${loginParams[field]}-tampered`,
      };
      const env = installEnv({ cryptoValue: { subtle: makeSubtle(), getRandomValues } });
      try {
        const err = await tamperOf(verifyLoginParams(mutated));
        assert.equal(err.code, SIG_TAMPER, `${field} mutation must be classified as tampering`);
      } finally {
        env.restore();
      }
    }
  });

  test('pubId mismatch and undecodable signature are tampering, not environment', async () => {
    const env = installEnv({ cryptoValue: { subtle: makeSubtle(), getRandomValues } });
    try {
      const mismatched = { ...signedParams(), pubId: 'pub-id-2' };
      assert.equal((await tamperOf(verifyLoginParams(mismatched))).code, SIG_TAMPER);

      const garbage = { ...signedParams(), sig: '!!!not-base64!!!' };
      assert.equal((await tamperOf(verifyLoginParams(garbage))).code, SIG_TAMPER);
    } finally {
      env.restore();
    }
  });

  test('a false verify result is tampering', async () => {
    const env = installEnv({ cryptoValue: { subtle: makeSubtle({ verifyResult: false }) } });
    try {
      const err = await tamperOf(verifyLoginParams(signedParams()));
      assert.equal(err.code, SIG_TAMPER);
      assert.equal(env.infos.length, 0);
    } finally {
      env.restore();
    }
  });

  test('missing crypto.subtle degrades with unavailable + one console.info', async () => {
    // A non-Secure-Context browser still has a crypto object with
    // getRandomValues — only subtle (and friends) are gated away.
    const env = installEnv({ cryptoValue: { getRandomValues } });
    try {
      const result = await verifyLoginParams(signedParams());
      assert.deepEqual(result, { verified: false, legacy: true, unavailable: true });
      assert.equal(env.infos.length, 1);
      assert.match(env.infos[0], /WebCrypto Ed25519 unavailable/);
    } finally {
      env.restore();
    }
  });

  test('absent global crypto object also degrades', async () => {
    const env = installEnv({ cryptoValue: undefined });
    try {
      const result = await verifyLoginParams(signedParams());
      assert.deepEqual(result, { verified: false, legacy: true, unavailable: true });
      assert.equal(env.infos.length, 1);
    } finally {
      env.restore();
    }
  });

  test('WebCrypto Ed25519 unsupported (NotSupportedError) degrades instead of locking', async () => {
    const subtle = makeSubtle({
      importThrows: Object.assign(new Error('Ed25519 unsupported'), { name: 'NotSupportedError' }),
    });
    const env = installEnv({ cryptoValue: { subtle, getRandomValues } });
    try {
      const result = await verifyLoginParams(signedParams());
      assert.deepEqual(result, { verified: false, legacy: true, unavailable: true });
      assert.equal(env.infos.length, 1);
    } finally {
      env.restore();
    }
  });

  test('corrupt key material (DataError / garbage PEM) is tampering, not environment', async () => {
    const subtle = makeSubtle({
      importThrows: Object.assign(new Error('malformed key data'), { name: 'DataError' }),
    });
    const env = installEnv({ cryptoValue: { subtle, getRandomValues } });
    try {
      const err = await tamperOf(verifyLoginParams(signedParams()));
      assert.equal(err.code, SIG_TAMPER);
      assert.equal(env.infos.length, 0);
    } finally {
      env.restore();
    }

    const garbageKey = { publicKeyPem: 'not a real pem', pubId: 'pub-id-1' };
    const env2 = installEnv({
      cryptoValue: { subtle: makeSubtle(), getRandomValues },
      fetchImpl: () => Promise.resolve({ ok: true, json: async () => garbageKey }),
    });
    try {
      const err = await tamperOf(verifyLoginParams(signedParams()));
      assert.equal(err.code, SIG_TAMPER);
    } finally {
      env2.restore();
    }
  });

  test('unparseable key-endpoint JSON is tampering', async () => {
    const env = installEnv({
      cryptoValue: { subtle: makeSubtle(), getRandomValues },
      fetchImpl: () => Promise.resolve({ ok: true, json: async () => { throw new Error('bad json'); } }),
    });
    try {
      const err = await tamperOf(verifyLoginParams(signedParams()));
      assert.equal(err.code, SIG_TAMPER);
    } finally {
      env.restore();
    }
  });

  test('params without signature fields stay on the legacy path', async () => {
    const env = installEnv({ cryptoValue: { subtle: makeSubtle(), getRandomValues } });
    try {
      const result = await verifyLoginParams({ ...loginParams });
      assert.deepEqual(result, { verified: false, legacy: true });
      assert.equal(env.infos.length, 0);
    } finally {
      env.restore();
    }
  });

  test('key-endpoint failure or non-ok response stays on the legacy path', async () => {
    const rejecting = installEnv({
      cryptoValue: { subtle: makeSubtle(), getRandomValues },
      fetchImpl: () => Promise.reject(new Error('network down')),
    });
    try {
      assert.deepEqual(
        await verifyLoginParams(signedParams()),
        { verified: false, legacy: true },
      );
      assert.equal(rejecting.infos.length, 0);
    } finally {
      rejecting.restore();
    }

    const notOk = installEnv({
      cryptoValue: { subtle: makeSubtle(), getRandomValues },
      fetchImpl: () => Promise.resolve({ ok: false, json: async () => ({}) }),
    });
    try {
      assert.deepEqual(
        await verifyLoginParams(signedParams()),
        { verified: false, legacy: true },
      );
    } finally {
      notOk.restore();
    }
  });
});
