/**
 * Customer-Owned Immutable 10-Year Evidence Packager (EU CRA Article 13/14).
 * Produces deterministic, canonically hashed evidence bundles with Ed25519 signatures
 * and RFC 3161 / Sigstore-compatible timestamp attestation envelopes (zero external deps).
 */

import { LEGAL_DISCLAIMER } from './types.js';
             
                    
                
                        
                  
                 
                     
                  
                  
                    
                        
                    
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  sha256Hex,
  utf8ToBytes,
} from './crypto-utils.js';
import {
  importMlDsa65PrivateKey,
  importMlDsa65PublicKey,
  isMlDsa65Supported,
} from './vex.js';

export const EVIDENCE_BUNDLE_SCHEMA_VERSION = 'cra-evidence-bundle-v2'         ;

// ASN.1 DER SPKI 12-byte prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

                                           
               
                     
                      
                       
                                     
                               
                                      
                 
                                           
                    
                               
                       
                  
                              
 

function makeFile(path        , contentType        , content        )                     {
  const bytes = utf8ToBytes(content);
  return {
    path,
    contentType,
    sha256: sha256Hex(bytes),
    byteLength: bytes.byteLength,
    content,
  };
}

function hexToBytes(hex        )             {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error('Invalid hex digest for RFC 3161 request');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Builds a standards-compliant ASN.1 DER RFC 3161 `TimeStampReq` for a SHA-256 hex digest
 * (OID 2.16.840.1.101.3.4.2.1, version 1, certReq = TRUE) suitable for POSTing to an
 * enterprise RFC 3161 TSA (e.g. DigiCert TSA) with `Content-Type: application/timestamp-query`.
 */
export function buildRfc3161RequestDer(sha256DigestHex        )             {
  const digest = hexToBytes(sha256DigestHex);
  if (digest.byteLength !== 32) {
    throw new Error(`Expected 32-byte SHA-256 digest, got ${digest.byteLength} bytes`);
  }
  // DER structure:
  // SEQUENCE {
  //   INTEGER 1 (version)
  //   SEQUENCE (MessageImprint) {
  //     SEQUENCE (AlgorithmIdentifier: sha256 + NULL)
  //       06 09 60 86 48 01 65 03 04 02 01 05 00
  //     OCTET STRING (32 bytes)
  //   }
  //   BOOLEAN TRUE (certReq) -> 01 01 ff
  // }
  const prefix = new Uint8Array([
    0x30, 0x39, // SEQUENCE (57 bytes)
    0x02, 0x01, 0x01, // INTEGER 1
    0x30, 0x31, // SEQUENCE (49 bytes) MessageImprint
    0x30, 0x0d, // SEQUENCE (13 bytes) AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // OID sha256
    0x05, 0x00, // NULL
    0x04, 0x20, // OCTET STRING (32 bytes)
  ]);
  const suffix = new Uint8Array([0x01, 0x01, 0xff]); // BOOLEAN TRUE (certReq)

  const out = new Uint8Array(prefix.length + digest.length + suffix.length);
  out.set(prefix, 0);
  out.set(digest, prefix.length);
  out.set(suffix, prefix.length + digest.length);
  return out;
}

async function importSigningKey(privateKey                     )                     {
  if (typeof privateKey !== 'string') {
    return crypto.subtle.importKey('jwk', privateKey, { name: 'Ed25519' }, false, ['sign']);
  }
  const trimmed = privateKey.trim();
  if (trimmed.startsWith('{')) {
    return crypto.subtle.importKey('jwk', JSON.parse(trimmed)              , { name: 'Ed25519' }, false, [
      'sign',
    ]);
  }
  return crypto.subtle.importKey('pkcs8', base64ToBytes(trimmed), { name: 'Ed25519' }, false, ['sign']);
}

async function importVerifyKey(publicKey                     )                     {
  if (typeof publicKey !== 'string') {
    return crypto.subtle.importKey('jwk', publicKey, { name: 'Ed25519' }, false, ['verify']);
  }
  const trimmed = publicKey.trim();
  if (trimmed.startsWith('{')) {
    return crypto.subtle.importKey('jwk', JSON.parse(trimmed)              , { name: 'Ed25519' }, false, [
      'verify',
    ]);
  }
  const raw = trimmed.startsWith('ed25519:') ? trimmed.slice('ed25519:'.length) : trimmed;
  const bytes = base64ToBytes(raw);
  const spki =
    bytes.length === 32
      ? (() => {
          const buf = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
          buf.set(ED25519_SPKI_PREFIX, 0);
          buf.set(bytes, ED25519_SPKI_PREFIX.length);
          return buf;
        })()
      : bytes;
  return crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
}

function buildManifestPayload(
  schemaVersion        ,
  repoFullName        ,
  releaseTag        ,
  createdAt        ,
  files                      ,
)         {
  return canonicalJson({
    schemaVersion,
    repoFullName,
    releaseTag,
    createdAt,
    files: files.map((f) => ({
      path: f.path,
      contentType: f.contentType,
      sha256: f.sha256,
      byteLength: f.byteLength,
    })),
  });
}

/**
 * Packages a deterministic, immutable EU CRA evidence bundle containing SBOM, OpenVEX,
 * triage audit log, ENISA SRP 1:1 worksheet, and Article 14(8) customer advisory with
 * per-file SHA-256 hashes, canonical manifest hash, optional Ed25519 signature, and
 * RFC 3161 / Sigstore-compatible timestamp attestation envelope.
 */
export async function buildEvidenceBundle(
  input                          ,
)                          {
  const createdAt = input.generatedAt ?? new Date().toISOString();
  const triageEvents = [...(input.triageEvents ?? [])].sort((a, b) =>
    `${a.triagedAt}:${a.vulnerabilityId}`.localeCompare(`${b.triagedAt}:${b.vulnerabilityId}`),
  );
  const dossiers = input.dossiers ?? [];

  const sbomContent = JSON.stringify(input.sbom, null, 2) + '\n';
  const vexContent = JSON.stringify(input.vex, null, 2) + '\n';
  const triageLogContent =
    JSON.stringify(
      {
        schemaVersion: EVIDENCE_BUNDLE_SCHEMA_VERSION,
        repo: input.repo,
        releaseTag: input.releaseTag,
        generatedAt: createdAt,
        triageEvents,
      },
      null,
      2,
    ) + '\n';

  const srpWorksheetContent =
    dossiers.length > 0
      ? dossiers
          .map(
            (d) =>
              d.webFormWorksheetMarkdown ??
              d.markdownChecklist,
          )
          .join('\n\n---\n\n') + '\n'
      : [
          `# ENISA SRP 1:1 Worksheet — ${input.repo} (${input.releaseTag})`,
          '',
          `Generated at \`${createdAt}\`. Zero confirmed actively exploited vulnerabilities at bundle creation time; no ENISA Article 14 notification required.`,
          '',
          `> ${LEGAL_DISCLAIMER}`,
          '',
        ].join('\n');

  const art14_8Content =
    dossiers.length > 0
      ? dossiers
          .map(
            (d) =>
              d.article14_8Advisory?.markdown ??
              `# Article 14(8) Advisory — ${d.vulnerability.vulnId}\n\n${d.vulnerability.summary}`,
          )
          .join('\n\n---\n\n') + '\n'
      : [
          `# EU CRA Article 14(8) Customer Advisory — ${input.repo} (${input.releaseTag})`,
          '',
          `Generated at \`${createdAt}\`. No customer security advisory required at bundle creation time.`,
          '',
          `> ${LEGAL_DISCLAIMER}`,
          '',
        ].join('\n');

  const files                       = [
    makeFile('art14-8-advisory.md', 'text/markdown; charset=utf-8', art14_8Content),
    makeFile('sbom.cdx.json', 'application/vnd.cyclonedx+json; charset=utf-8', sbomContent),
    makeFile('srp-worksheet.md', 'text/markdown; charset=utf-8', srpWorksheetContent),
    makeFile('triage-log.json', 'application/json; charset=utf-8', triageLogContent),
    makeFile('vex.json', 'application/vnd.openvex+json; charset=utf-8', vexContent),
  ];

  const manifestPayload = buildManifestPayload(
    EVIDENCE_BUNDLE_SCHEMA_VERSION,
    input.repo,
    input.releaseTag,
    createdAt,
    files,
  );
  const manifestSha256 = sha256Hex(manifestPayload);
  const bundleId = `evb_${manifestSha256.slice(0, 16)}`;

  let signature                                   ;
  if (input.privateKeyB64 && input.keyId) {
    const manifestBytes = utf8ToBytes(manifestPayload);
    const signingKey = await importSigningKey(input.privateKeyB64);
    const sigBuf = await crypto.subtle.sign('Ed25519', signingKey, manifestBytes                );
    let pqcBlock                               ;
    if (input.pqcPrivateKey && input.pqcKeyId && (await isMlDsa65Supported())) {
      const pqcKey = await importMlDsa65PrivateKey(input.pqcPrivateKey);
      const pqcSigBuf = await crypto.subtle.sign('ML-DSA-65', pqcKey, manifestBytes                );
      pqcBlock = {
        algorithm: 'ML-DSA-65',
        standard: 'NIST FIPS 204',
        keyId: input.pqcKeyId,
        ...(input.pqcPublicKeySpkiB64 ? { publicKeySpkiB64: input.pqcPublicKeySpkiB64 } : {}),
        value: bytesToBase64Url(new Uint8Array(pqcSigBuf)),
        signedAt: createdAt,
      };
    }
    signature = {
      algorithm: 'Ed25519',
      keyId: input.keyId,
      value: bytesToBase64Url(new Uint8Array(sigBuf)),
      signedAt: createdAt,
      ...(pqcBlock ? { pqc: pqcBlock } : {}),
    };
  }

  // Only attach `rfc3161TokenBase64` when an actual TSA TimeStampResp token was provided
  // (never populate an unsent TimeStampReq as if it were a signed TSA token).
  const rfc3161TokenBase64 =
    input.rfc3161TokenBase64 && input.rfc3161TokenBase64.trim().length > 0
      ? input.rfc3161TokenBase64.trim()
      : undefined;

  return {
    bundleId,
    schemaVersion: EVIDENCE_BUNDLE_SCHEMA_VERSION,
    createdAt,
    repoFullName: input.repo,
    releaseTag: input.releaseTag,
    files,
    manifestSha256,
    ...(signature ? { signature } : {}),
    ...(rfc3161TokenBase64 ? { rfc3161TokenBase64 } : {}),
    ...(input.tsaUrl ? { tsaUrl: input.tsaUrl } : {}),
  };
}

/**
 * Verifies an EvidenceBundle's per-file SHA-256 digests, canonical manifest SHA-256,
 * and (if signed) Ed25519 signature over the canonical manifest.
 */
export async function verifyEvidenceBundle(
  bundle                ,
  publicKeyB64                      ,
  pqcPublicKey                           ,
)                                                                                    {
  const errors           = [];
  let pqcVerified                        = 'not_present';

  for (const file of bundle.files) {
    const bytes = utf8ToBytes(file.content);
    const actualHash = sha256Hex(bytes);
    if (actualHash !== file.sha256) {
      errors.push(`File hash mismatch for ${file.path}`);
    }
    if (bytes.byteLength !== file.byteLength) {
      errors.push(`File byteLength mismatch for ${file.path}`);
    }
  }

  const manifestPayload = buildManifestPayload(
    bundle.schemaVersion,
    bundle.repoFullName,
    bundle.releaseTag,
    bundle.createdAt,
    bundle.files,
  );
  const expectedManifestSha = sha256Hex(manifestPayload);
  if (expectedManifestSha !== bundle.manifestSha256) {
    errors.push('Manifest SHA-256 mismatch');
  }

  if (!bundle.signature) {
    if (publicKeyB64 !== undefined) {
      errors.push('Missing Ed25519 signature on evidence bundle (public key supplied for verification)');
    }
  } else {
    const manifestBytes = utf8ToBytes(manifestPayload);
    try {
      const keySource                             =
        publicKeyB64 !== undefined
          ? publicKeyB64
          : bundle.signature.keyId.startsWith('ed25519:')
            ? bundle.signature.keyId
            : null;
      if (!keySource) {
        errors.push('Cannot resolve public key for bundle signature verification');
      } else {
        const key = await importVerifyKey(keySource);
        const ok = await crypto.subtle.verify(
          'Ed25519',
          key,
          base64UrlToBytes(bundle.signature.value)                ,
          manifestBytes                ,
        );
        if (!ok) {
          errors.push('Invalid Ed25519 signature on evidence bundle manifest');
        }
      }
    } catch (err) {
      errors.push(
        `Evidence bundle signature verification failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (bundle.signature.pqc) {
      const pqc = bundle.signature.pqc;
      if (!(await isMlDsa65Supported())) {
        pqcVerified = 'runtime_unsupported';
      } else {
        try {
          const pqcKeySource = pqcPublicKey ?? pqc.publicKeySpkiB64 ?? null;
          if (!pqcKeySource) {
            pqcVerified = false;
            errors.push('Cannot resolve ML-DSA-65 public key for evidence bundle verification');
          } else {
            const pqcKey = await importMlDsa65PublicKey(pqcKeySource);
            const okPqc = await crypto.subtle.verify(
              'ML-DSA-65',
              pqcKey,
              base64UrlToBytes(pqc.value)                ,
              manifestBytes                ,
            );
            pqcVerified = okPqc;
            if (!okPqc) {
              errors.push('Invalid ML-DSA-65 post-quantum signature on evidence bundle manifest');
            }
          }
        } catch (err) {
          pqcVerified = false;
          errors.push(
            `Evidence bundle ML-DSA-65 verification failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }
  }

  return { valid: errors.length === 0, errors, pqcVerified };
}
