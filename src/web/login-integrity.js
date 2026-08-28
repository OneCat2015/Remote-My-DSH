// Login-parameter integrity verification (browser control plane).
// Extracted from login.js so tests can execute the real module in Node with a
// controlled globalThis.crypto (tests/login-integrity.test.js); esbuild inlines
// this module into lib/web/login.bundle.js like any other relative import.
//
// Failure model (REMOTE_SIGFAIL_INCIDENT_2026-08-27, three-way split — the
// caller maps these to different UX, so they must never be conflated):
//   environment    -> resolves { verified:false, legacy:true, unavailable:true }
//                     for a non-Secure-Context origin (no crypto.subtle) or a
//                     browser whose WebCrypto lacks Ed25519; logs one
//                     console.info line so the real reason stays diagnosable.
//   legacy gateway -> resolves { verified:false, legacy:true } when the params
//                     carry no signature fields or the key endpoint is
//                     unreachable (plain compatibility path, no signal).
//   tampering      -> throws an Error carrying code = SIG_TAMPER (verify
//                     returned false, key bytes corrupt, signature undecodable,
//                     pubId mismatch, unsupported sigAlg, …). Everything that
//                     is not provably an environment limitation is classified
//                     as tampering, so an attacker cannot downgrade
//                     verification by crafting errors.
// The module never carries localized copy; login.js maps SIG_TAMPER to the
// user-facing message.
export const SIG_TAMPER = 'REMOTE_SIG_TAMPER';

function tamperError() {
  return Object.assign(new Error('login parameter signature verification failed'), {
    code: SIG_TAMPER,
  });
}

// Must remain byte-for-byte aligned with server/signing-key.ts.
export function canonicalLoginParams(value) {
  return JSON.stringify({
    v: 1,
    salt: value.salt,
    challenge: value.challenge,
    preSessionId: value.preSessionId,
    serverPub: value.serverPub,
    cryptoOff: value.cryptoOff === true,
    iterations: Number(value.iterations),
  });
}

function b64ToBytes(value) {
  const binary = atob(String(value));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function environmentDegrade() {
  // Environment limitation, NOT tampering: degrade to the compatible login
  // path, but keep one console line so the silent skip stays diagnosable.
  console.info('[remote-my-dsh] login-param signature skipped: WebCrypto Ed25519 unavailable in this context');
  return { verified: false, legacy: true, unavailable: true };
}

export async function verifyLoginParams(value) {
  const complete = typeof value.sig === 'string' && typeof value.sigAlg === 'string' &&
    typeof value.pubId === 'string';
  if (!complete) return { verified: false, legacy: true };
  if (value.sigAlg !== 'ed25519') throw tamperError();
  // Non-Secure-Context origins (e.g. http://192.168.x.x:3443) expose no
  // crypto.subtle at all; some browsers expose subtle but lack the Ed25519
  // algorithm. Both are environment limitations, never tampering.
  if (
    typeof crypto === 'undefined' || !crypto?.subtle?.importKey ||
    typeof TextEncoder === 'undefined'
  ) {
    return environmentDegrade();
  }
  let keyRes;
  try {
    keyRes = await fetch('/remote/server-signing-key', { cache: 'no-store' });
  } catch {
    return { verified: false, legacy: true };
  }
  if (!keyRes.ok) return { verified: false, legacy: true };
  let keyData;
  try {
    keyData = await keyRes.json();
  } catch {
    throw tamperError();
  }
  if (!keyData || typeof keyData.publicKeyPem !== 'string' || keyData.pubId !== value.pubId) {
    throw tamperError();
  }
  let publicKey;
  try {
    const pem = keyData.publicKeyPem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, '');
    publicKey = await crypto.subtle.importKey(
      'spki', b64ToBytes(pem), { name: 'Ed25519' }, false, ['verify'],
    );
  } catch (err) {
    // importKey only touches the gateway's own key material: NotSupportedError
    // means the browser cannot do Ed25519 at all (environment); anything else
    // means the key bytes are corrupt (tampering).
    if (err && err.name === 'NotSupportedError') return environmentDegrade();
    throw tamperError();
  }
  let valid;
  try {
    const signature = b64ToBytes(value.sig);
    valid = await crypto.subtle.verify(
      'Ed25519', publicKey, signature, new TextEncoder().encode(canonicalLoginParams(value)),
    );
  } catch {
    // After a successful importKey the implementation supports Ed25519, so a
    // throwing verify is not a capability gap; treat it as tampering.
    throw tamperError();
  }
  if (!valid) throw tamperError();
  return { verified: true, legacy: false };
}
