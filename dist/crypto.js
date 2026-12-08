                                                               

                                         
                 
                  
                     
                 
                    
                         
 

/**
 * Deterministic canonical JSON (recursive lexicographically sorted keys).
 */
export function canonicalizeJson(value         )         {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const obj = value                           ;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(',')}}`;
}

export function decodeBase64Any(input        )             {
  const normalized = input
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function encodeBase64Url(bytes            )         {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i] );
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function importEd25519PublicKey(keyMaterial                     )                     {
  if (typeof keyMaterial === 'object') {
    return crypto.subtle.importKey('jwk', keyMaterial, { name: 'Ed25519' }, false, ['verify']);
  }

  const trimmed = keyMaterial.trim();
  if (trimmed.startsWith('{')) {
    const jwk = JSON.parse(trimmed)              ;
    return crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
  }

  // Strip optional `ed25519:` self-verifying keyId prefix and PEM headers if present
  const withoutPrefix = /^ed25519:/i.test(trimmed) ? trimmed.slice('ed25519:'.length) : trimmed;
  const stripped = withoutPrefix
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');

  const raw = decodeBase64Any(stripped);
  // 32-byte raw Ed25519 public key vs SPKI DER (44 bytes)
  if (raw.byteLength === 32) {
    return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
  }
  return crypto.subtle.importKey('spki', raw, { name: 'Ed25519' }, false, ['verify']);
}

function extractEmbeddedPublicKey(
  doc                 ,
  explicitKey                      ,
)                                  {
  if (explicitKey) return explicitKey;

  const sigAny = doc.signature                                                  ;
  const docAny = doc                                      ;

  if (sigAny) {
    if (typeof sigAny.publicKey === 'string' && sigAny.publicKey.length > 0) {
      return sigAny.publicKey;
    }
    if (sigAny.publicKeyJwk && typeof sigAny.publicKeyJwk === 'object') {
      return sigAny.publicKeyJwk              ;
    }
    if (typeof sigAny.publicKeyJwk === 'string' && sigAny.publicKeyJwk.length > 0) {
      return sigAny.publicKeyJwk;
    }
    if (typeof sigAny.spki === 'string' && sigAny.spki.length > 0) {
      return sigAny.spki;
    }
    // Support did:key or keyId carrying an inline SPKI/raw key suffix like "ed25519:<base64>"
    if (typeof sigAny.keyId === 'string' && sigAny.keyId.startsWith('ed25519:')) {
      const candidate = sigAny.keyId.slice('ed25519:'.length);
      if (candidate.length >= 40) return candidate;
    }
  }

  if (typeof docAny.publicKey === 'string' && docAny.publicKey.length > 0) {
    return docAny.publicKey;
  }
  if (docAny.publicKeyJwk && typeof docAny.publicKeyJwk === 'object') {
    return docAny.publicKeyJwk              ;
  }

  return undefined;
}

/**
 * Verifies an Ed25519-signed OpenVEX document via WebCrypto `crypto.subtle`.
 * Strips top-level `signature` before computing canonical sorted JSON payload.
 */
export async function verifyEd25519VexDocument(
  doc                 ,
  publicKey                      ,
)                                  {
  const statementCount = Array.isArray(doc.statements) ? doc.statements.length : 0;

  if (!doc.signature) {
    return {
      valid: false,
      reason: 'OpenVEX document is missing a signature block.',
      statementCount,
    };
  }

  if (doc.signature.algorithm !== 'Ed25519') {
    return {
      valid: false,
      reason: `Unsupported signature algorithm: ${String(doc.signature.algorithm)}`,
      algorithm: String(doc.signature.algorithm),
      keyId: doc.signature.keyId,
      signedAt: doc.signature.signedAt,
      statementCount,
    };
  }

  const keyMaterial = extractEmbeddedPublicKey(doc, publicKey);
  if (!keyMaterial) {
    return {
      valid: false,
      reason: 'No Ed25519 public key available in document, response headers, or tool input.',
      algorithm: doc.signature.algorithm,
      keyId: doc.signature.keyId,
      signedAt: doc.signature.signedAt,
      statementCount,
    };
  }

  let cryptoKey           ;
  try {
    cryptoKey = await importEd25519PublicKey(keyMaterial);
  } catch (err) {
    return {
      valid: false,
      reason: `Failed to import Ed25519 public key: ${err instanceof Error ? err.message : String(err)}`,
      algorithm: doc.signature.algorithm,
      keyId: doc.signature.keyId,
      signedAt: doc.signature.signedAt,
      statementCount,
    };
  }

  let sigBytes            ;
  try {
    sigBytes = decodeBase64Any(doc.signature.value);
  } catch (err) {
    return {
      valid: false,
      reason: `Malformed signature encoding: ${err instanceof Error ? err.message : String(err)}`,
      algorithm: doc.signature.algorithm,
      keyId: doc.signature.keyId,
      signedAt: doc.signature.signedAt,
      statementCount,
    };
  }

  const unsignedCopy                          = { ...(doc                                      ) };
  delete unsignedCopy.signature;

  const canonical = canonicalizeJson(unsignedCopy);
  const payloadBytes = new TextEncoder().encode(canonical);

  let verified = false;
  try {
    verified = await crypto.subtle.verify({ name: 'Ed25519' }, cryptoKey, sigBytes, payloadBytes);
  } catch (err) {
    return {
      valid: false,
      reason: `WebCrypto verification error: ${err instanceof Error ? err.message : String(err)}`,
      algorithm: doc.signature.algorithm,
      keyId: doc.signature.keyId,
      signedAt: doc.signature.signedAt,
      statementCount,
    };
  }

  return {
    valid: verified,
    reason: verified ? undefined : 'Ed25519 signature does not match canonical OpenVEX payload.',
    algorithm: doc.signature.algorithm,
    keyId: doc.signature.keyId,
    signedAt: doc.signature.signedAt,
    statementCount,
  };
}
