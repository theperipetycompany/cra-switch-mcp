/**
 * OpenVEX v0.2.0 builder, `.cra-vex.json` config parser, and WebCrypto Ed25519
 * keygen / canonical JSON signing / verification (zero dependencies).
 */

import { SCHEMA_VERSIONS } from './types.js';
             
                   
                   
                    
                       
               
                                  
                  
                  
                       
                   
                    
                        
                
                      
                 
                    
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  canonicalJson,
  sha256Hex,
  utf8ToBytes,
} from './crypto-utils.js';
import { resolveAlertTriageState } from './feeds.js';

const VALID_JUSTIFICATIONS = new Set                      ([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
]);

// ASN.1 DER SubjectPublicKeyInfo (SPKI) 12-byte prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

                                 
                                             
                        
                                           
                       
                                                                   
                
                            
                           
 

                                 
                                                                 
                        
                                           
                       
                                                                   
                
                                 
                                
 

                                    
                                       
                
                                                                                                 
                            
                                                                                                             
                       
 

                                    
              
                  
                
                   
                     
                       
                      
                           
                                  
                                                                                                                                                                                     
                                     
                                                                                                                      
                                                  
                               
 

                                             
                 
                  
 

                                            
                                                                                    
                        
 

const BLOCKED_WEBHOOK_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
]         ;

/**
 * Validates an outbound alert webhook URL against SSRF vectors.
 * Requires `https://` public FQDN hostnames (or `dryrun://` ONLY when `allowDryRun: true`);
 * rejects `http://`, non-HTTP schemes, localhost, `.local`/`.internal`/`.localhost` domains,
 * single-label hostnames, embedded credentials, and all raw IPv4 / IPv6 literals.
 */
export function validateWebhookUrl(
  rawUrl        ,
  opts                            ,
)                             {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, reason: 'webhookUrl must not be empty' };
  }
  let parsed     ;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: 'webhookUrl must be a valid URL' };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol === 'dryrun:') {
    if (opts?.allowDryRun === true) {
      return { valid: true };
    }
    return {
      valid: false,
      reason: 'webhookUrl scheme "dryrun:" is only allowed when allowDryRun is enabled',
    };
  }
  if (protocol !== 'https:') {
    return {
      valid: false,
      reason: `webhookUrl scheme "${protocol}" is not allowed; must use https://`,
    };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'webhookUrl must not contain embedded credentials' };
  }

  const rawHost = parsed.hostname.toLowerCase();
  const host = rawHost.replace(/\.+$/, '');
  if (!host) {
    return { valid: false, reason: 'webhookUrl must include a hostname' };
  }

  // Reject raw IPv6 literals (`[::1]`, `[::ffff:169.254.169.254]`, etc.)
  if (host.startsWith('[') || host.endsWith(']') || host.includes(':')) {
    return { valid: false, reason: 'webhookUrl must not target raw IPv6 literals' };
  }

  // Reject raw IPv4 literals (WHATWG URL normalizes decimal/hex/octal IPs to dotted IPv4)
  if (/^\d+(?:\.\d+)*$/.test(host)) {
    return { valid: false, reason: 'webhookUrl must not target raw IPv4 literals' };
  }

  if (host === 'localhost' || host === 'ip6-localhost' || host === 'ip6-loopback') {
    return { valid: false, reason: 'webhookUrl must not target localhost' };
  }

  for (const suffix of BLOCKED_WEBHOOK_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { valid: false, reason: `webhookUrl must not target internal domain (${suffix})` };
    }
  }

  // Reject single-label hostnames (e.g. `metadata`, `redis`, `intranet`) or malformed labels
  if (!host.includes('.') || host.startsWith('.') || host.includes('..')) {
    return { valid: false, reason: 'webhookUrl hostname must be a public FQDN' };
  }

  return { valid: true };
}

/**
 * Validates and returns a safe outbound webhook URL, or throws an Error on SSRF/invalid URLs.
 */
export function validateSafeWebhookUrl(
  rawUrl        ,
  opts                            ,
)         {
  const check = validateWebhookUrl(rawUrl, opts);
  if (!check.valid) {
    throw new Error(`Unsafe webhookUrl: ${check.reason ?? 'disallowed URL'}`);
  }
  return rawUrl.trim();
}

export function isSafeWebhookUrl(rawUrl        , opts                            )          {
  return validateWebhookUrl(rawUrl, opts).valid;
}

const VALID_DETERMINATIONS = new Set                     ([
  'confirmed_exploited',
  'not_affected',
  'watchlist',
]);

/**
 * Parses and validates a repository `.cra-vex.json` (v1 or v2) configuration file.
 * Remains 100% backward-compatible with v1 while supporting v2 triageEvents,
 * coordinatorCsirt, euMemberStatesDistributed, and evidenceExport settings.
 */
export function parseCraVexConfig(
  rawJson        ,
  sourcePath = '.cra-vex.json',
  opts                            ,
)                   {
  let parsed         ;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(
      `Invalid .cra-vex.json JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('.cra-vex.json must be a JSON object');
  }

  const obj = parsed                           ;
  const rawVersion = obj.version;
  let version           ;
  if (rawVersion === '1' || rawVersion === '2') {
    version = rawVersion;
  } else {
    throw new Error(
      `Unsupported .cra-vex.json version: expected "1" or "2", got ${JSON.stringify(rawVersion)}`,
    );
  }

  const rawSuppressions =
    obj.suppressions === undefined && version === '2' ? [] : obj.suppressions;
  if (!Array.isArray(rawSuppressions)) {
    throw new Error('.cra-vex.json must include a "suppressions" array');
  }

  const suppressions                   = [];
  for (let i = 0; i < rawSuppressions.length; i++) {
    const rawSup = rawSuppressions[i];
    if (!rawSup || typeof rawSup !== 'object' || Array.isArray(rawSup)) {
      throw new Error(`Invalid suppression at index ${i}: expected object`);
    }
    const sup = rawSup                           ;
    const vulnerabilityId =
      typeof sup.vulnerabilityId === 'string' ? sup.vulnerabilityId.trim() : '';
    if (!vulnerabilityId) {
      throw new Error(`Suppression at index ${i} requires a non-empty vulnerabilityId`);
    }

    const status = sup.status;
    if (status !== 'not_affected' && status !== 'fixed') {
      throw new Error(
        `Suppression at index ${i} has invalid status ${JSON.stringify(status)}; expected "not_affected" or "fixed"`,
      );
    }

    let justification                                  ;
    if (sup.justification !== undefined) {
      if (
        typeof sup.justification !== 'string' ||
        !VALID_JUSTIFICATIONS.has(sup.justification                        )
      ) {
        throw new Error(
          `Suppression at index ${i} has invalid OpenVEX justification: ${JSON.stringify(sup.justification)}`,
        );
      }
      justification = sup.justification                        ;
    }

    if (sup.expiresAt !== undefined) {
      if (typeof sup.expiresAt !== 'string' || Number.isNaN(Date.parse(sup.expiresAt))) {
        throw new Error(`Suppression at index ${i} has invalid ISO expiresAt timestamp`);
      }
    }

    const record                 = {
      vulnerabilityId,
      status,
      sourcePath:
        typeof sup.sourcePath === 'string' && sup.sourcePath.trim().length > 0
          ? sup.sourcePath.trim()
          : sourcePath,
    };
    if (typeof sup.purl === 'string' && sup.purl.trim().length > 0) {
      record.purl = sup.purl.trim();
    }
    if (justification) record.justification = justification;
    if (typeof sup.impactStatement === 'string' && sup.impactStatement.trim().length > 0) {
      record.impactStatement = sup.impactStatement.trim();
    }
    if (typeof sup.expiresAt === 'string') {
      record.expiresAt = sup.expiresAt;
    }
    suppressions.push(record);
  }

  const config                   = {
    version,
    suppressions,
  };
  if (typeof obj.securityContactEmail === 'string' && obj.securityContactEmail.trim().length > 0) {
    config.securityContactEmail = obj.securityContactEmail.trim();
  }
  if (typeof obj.coordinatorCsirt === 'string' && obj.coordinatorCsirt.trim().length > 0) {
    config.coordinatorCsirt = obj.coordinatorCsirt.trim();
  }
  if (obj.euMemberStatesDistributed !== undefined) {
    if (!Array.isArray(obj.euMemberStatesDistributed)) {
      throw new Error('Invalid .cra-vex.json euMemberStatesDistributed: expected string array');
    }
    const states = obj.euMemberStatesDistributed
      .filter((s)              => typeof s === 'string' && s.trim().length > 0)
      .map((s) => s.trim().toUpperCase());
    if (states.length > 0) {
      config.euMemberStatesDistributed = Array.from(new Set(states));
    }
  }
  if (obj.webhookUrl !== undefined) {
    if (typeof obj.webhookUrl !== 'string') {
      throw new Error('Invalid .cra-vex.json webhookUrl: expected string');
    }
    const trimmedUrl = obj.webhookUrl.trim();
    if (trimmedUrl.length > 0) {
      try {
        config.webhookUrl = validateSafeWebhookUrl(trimmedUrl, opts);
      } catch (err) {
        throw new Error(
          `Invalid .cra-vex.json webhookUrl: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  if (obj.triageEvents !== undefined) {
    if (!Array.isArray(obj.triageEvents)) {
      throw new Error('Invalid .cra-vex.json triageEvents: expected array');
    }
    const triageEvents                      = [];
    for (let i = 0; i < obj.triageEvents.length; i++) {
      const rawEv = obj.triageEvents[i];
      if (!rawEv || typeof rawEv !== 'object' || Array.isArray(rawEv)) {
        throw new Error(`Invalid triageEvent at index ${i}: expected object`);
      }
      const ev = rawEv                           ;
      const vulnerabilityId =
        typeof ev.vulnerabilityId === 'string' ? ev.vulnerabilityId.trim() : '';
      if (!vulnerabilityId) {
        throw new Error(`triageEvent at index ${i} requires a non-empty vulnerabilityId`);
      }
      if (typeof ev.detectedAt !== 'string' || Number.isNaN(Date.parse(ev.detectedAt))) {
        throw new Error(`triageEvent at index ${i} requires a valid ISO detectedAt timestamp`);
      }
      if (typeof ev.triagedAt !== 'string' || Number.isNaN(Date.parse(ev.triagedAt))) {
        throw new Error(`triageEvent at index ${i} requires a valid ISO triagedAt timestamp`);
      }
      if (
        typeof ev.determination !== 'string' ||
        !VALID_DETERMINATIONS.has(ev.determination                       )
      ) {
        throw new Error(
          `triageEvent at index ${i} has invalid determination ${JSON.stringify(ev.determination)}`,
        );
      }
      const triagedBy = typeof ev.triagedBy === 'string' ? ev.triagedBy.trim() : '';
      if (!triagedBy) {
        throw new Error(`triageEvent at index ${i} requires a non-empty triagedBy`);
      }
      if (
        ev.statutoryClockStartedAt !== undefined &&
        (typeof ev.statutoryClockStartedAt !== 'string' ||
          Number.isNaN(Date.parse(ev.statutoryClockStartedAt)))
      ) {
        throw new Error(`triageEvent at index ${i} has invalid ISO statutoryClockStartedAt`);
      }
      const parsedEv                    = {
        vulnerabilityId,
        detectedAt: ev.detectedAt.trim(),
        triagedAt: ev.triagedAt.trim(),
        determination: ev.determination                       ,
        triagedBy,
      };
      if (typeof ev.purl === 'string' && ev.purl.trim().length > 0) {
        parsedEv.purl = ev.purl.trim();
      }
      if (typeof ev.statutoryClockStartedAt === 'string') {
        parsedEv.statutoryClockStartedAt = ev.statutoryClockStartedAt.trim();
      }
      if (typeof ev.note === 'string' && ev.note.trim().length > 0) {
        parsedEv.note = ev.note.trim();
      }
      triageEvents.push(parsedEv);
    }
    config.triageEvents = triageEvents;
  }

  if (obj.evidenceExport !== undefined) {
    if (!obj.evidenceExport || typeof obj.evidenceExport !== 'object' || Array.isArray(obj.evidenceExport)) {
      throw new Error('Invalid .cra-vex.json evidenceExport: expected object');
    }
    const ee = obj.evidenceExport                           ;
    const exportCfg                       = {};
    if (typeof ee.gitRepo === 'string' && ee.gitRepo.trim().length > 0) {
      exportCfg.gitRepo = ee.gitRepo.trim();
    }
    if (typeof ee.gitReleaseTagPrefix === 'string' && ee.gitReleaseTagPrefix.trim().length > 0) {
      exportCfg.gitReleaseTagPrefix = ee.gitReleaseTagPrefix.trim();
    }
    if (typeof ee.s3Endpoint === 'string' && ee.s3Endpoint.trim().length > 0) {
      try {
        exportCfg.s3Endpoint = validateSafeWebhookUrl(ee.s3Endpoint.trim(), opts);
      } catch (err) {
        throw new Error(
          `Invalid .cra-vex.json evidenceExport.s3Endpoint: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    if (typeof ee.s3Bucket === 'string' && ee.s3Bucket.trim().length > 0) {
      exportCfg.s3Bucket = ee.s3Bucket.trim();
    }
    if (typeof ee.s3Region === 'string' && ee.s3Region.trim().length > 0) {
      exportCfg.s3Region = ee.s3Region.trim();
    }
    if (typeof ee.s3Prefix === 'string' && ee.s3Prefix.trim().length > 0) {
      exportCfg.s3Prefix = ee.s3Prefix.trim();
    }
    if (ee.objectLockDays !== undefined) {
      if (
        typeof ee.objectLockDays !== 'number' ||
        !Number.isInteger(ee.objectLockDays) ||
        ee.objectLockDays <= 0
      ) {
        throw new Error('Invalid .cra-vex.json evidenceExport.objectLockDays: expected positive integer');
      }
      exportCfg.objectLockDays = ee.objectLockDays;
    }
    config.evidenceExport = exportCfg;
  }

  return config;
}

/**
 * Builds an OpenVEX v0.2.0 document from exploit matches and/or suppressions.
 */
export function buildOpenVexDocument(input                   )                  {
  const timestamp = input.timestamp ?? new Date().toISOString();
  const releaseTag = input.releaseTag ?? 'latest';
  const defaultProductId = `pkg:github/${input.repoFullName}@${releaseTag}`;
  const statements                     = [];
  const emittedVulnIds = new Set        ();
  const triageStateMap = new Map                          ();
  if (input.triageStates) {
    for (const [k, v] of Object.entries(input.triageStates)) {
      const normKey = k.trim().toUpperCase();
      if (normKey) triageStateMap.set(normKey, v);
    }
  }

  for (const match of input.matches ?? []) {
    const aliases = Array.from(
      new Set([match.cveId, match.euvdId].filter((x)              => Boolean(x) && x !== match.vulnId)),
    );
    const products =
      match.matchedComponents.length > 0
        ? match.matchedComponents.map((comp) => ({
            '@id': comp.purl,
            identifiers: { purl: comp.purl },
          }))
        : [{ '@id': defaultProductId, identifiers: { purl: defaultProductId } }];

    const vulnObj                                    = {
      name: match.vulnId,
    };
    if (match.cveId) {
      vulnObj['@id'] = `https://nvd.nist.gov/vuln/detail/${match.cveId}`;
    }
    if (aliases.length > 0) {
      vulnObj.aliases = aliases;
    }

    if (match.suppressed && match.suppression) {
      const stmt                   = {
        vulnerability: vulnObj,
        products,
        status: match.suppression.status,
        impact_statement:
          match.suppression.impactStatement ??
          `Suppressed via ${match.suppression.sourcePath} repository attestation.`,
        timestamp,
      };
      if (match.suppression.status === 'not_affected') {
        stmt.justification =
          match.suppression.justification ?? 'vulnerable_code_not_in_execute_path';
      }
      statements.push(stmt);
    } else {
      const explicitState =
        triageStateMap.get(match.vulnId.trim().toUpperCase()) ??
        (match.cveId ? triageStateMap.get(match.cveId.trim().toUpperCase()) : undefined) ??
        (match.euvdId ? triageStateMap.get(match.euvdId.trim().toUpperCase()) : undefined);
      const resolved = resolveAlertTriageState(
        match,
        input.suppressions ?? [],
        input.triageEvents ?? [],
        timestamp,
      );
      const effectiveState                   = explicitState ?? resolved.triageState;

      if (effectiveState === 'not_affected') {
        const status = resolved.suppression?.status ?? 'not_affected';
        const stmt                   = {
          vulnerability: vulnObj,
          products,
          status,
          impact_statement:
            resolved.suppression?.impactStatement ??
            resolved.triageEvent?.note ??
            'Triaged as not affected in shipped product.',
          timestamp,
        };
        if (status === 'not_affected') {
          stmt.justification =
            resolved.suppression?.justification ?? 'vulnerable_code_not_in_execute_path';
        }
        statements.push(stmt);
      } else if (effectiveState === 'confirmed_exploited') {
        statements.push({
          vulnerability: vulnObj,
          products,
          status: 'affected',
          action_statement:
            'Confirmed active exploitation in shipped product. Review ENISA Article 14 draft dossier and submit Early Warning within 24 hours of confirmation.',
          timestamp,
        });
      } else {
        statements.push({
          vulnerability: vulnObj,
          products,
          status: 'under_investigation',
          action_statement:
            'Under internal security triage (4-hour internal SLA). Statutory 24-hour ENISA Article 14 clock has not started pending human confirmation of active exploitation in the shipped product.',
          timestamp,
        });
      }
    }

    emittedVulnIds.add(match.vulnId.toUpperCase());
    if (match.cveId) emittedVulnIds.add(match.cveId.toUpperCase());
    if (match.euvdId) emittedVulnIds.add(match.euvdId.toUpperCase());
  }

  const docTsMs = Date.parse(timestamp);
  for (const sup of input.suppressions ?? []) {
    if (emittedVulnIds.has(sup.vulnerabilityId.toUpperCase())) continue;
    if (sup.expiresAt) {
      const expMs = Date.parse(sup.expiresAt);
      if (!Number.isNaN(expMs) && !Number.isNaN(docTsMs) && expMs <= docTsMs) {
        continue;
      }
    }
    const prodId = sup.purl ?? defaultProductId;
    const stmt                   = {
      vulnerability: {
        name: sup.vulnerabilityId,
        ...(sup.vulnerabilityId.toUpperCase().startsWith('CVE-')
          ? { '@id': `https://nvd.nist.gov/vuln/detail/${sup.vulnerabilityId.toUpperCase()}` }
          : {}),
      },
      products: [{ '@id': prodId, identifiers: { purl: prodId } }],
      status: sup.status,
      impact_statement:
        sup.impactStatement ?? `Declared in repository ${sup.sourcePath}.`,
      timestamp,
    };
    if (sup.status === 'not_affected') {
      stmt.justification = sup.justification ?? 'vulnerable_code_not_in_execute_path';
    }
    statements.push(stmt);
  }

  return {
    '@context': SCHEMA_VERSIONS.openvex,
    '@id':
      input.id ??
      `https://craswitch.dev/vex/${encodeURIComponent(input.repoFullName)}/${encodeURIComponent(releaseTag)}/${timestamp}`,
    author: input.author ?? 'CRA-Switch Automated Attestation',
    role: input.role ?? 'EU CRA Article 14 Exploit-Watch & OpenVEX Publisher',
    timestamp,
    version: input.version ?? 1,
    statements,
  };
}

// ---------------------------------------------------------------------------
// WebCrypto Ed25519 Keypair, Signing, and Verification
// ---------------------------------------------------------------------------

function stripSignature(doc                 )                                     {
  const copy                          = {};
  for (const [k, v] of Object.entries(doc)) {
    if (k === 'signature') continue;
    copy[k] = v;
  }
  return copy                                      ;
}

function buildSpkiFromRawPublicKey(raw32            )             {
  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + raw32.length);
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(raw32, ED25519_SPKI_PREFIX.length);
  return spki;
}

async function importPrivateKey(privateKey                     )                     {
  if (typeof privateKey !== 'string') {
    return crypto.subtle.importKey('jwk', privateKey, { name: 'Ed25519' }, false, ['sign']);
  }
  const trimmed = privateKey.trim();
  if (trimmed.startsWith('{')) {
    const jwk = JSON.parse(trimmed)              ;
    return crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
  }
  const pkcs8Bytes = base64ToBytes(trimmed);
  return crypto.subtle.importKey('pkcs8', pkcs8Bytes, { name: 'Ed25519' }, false, ['sign']);
}

async function importPublicKey(publicKey                     )                     {
  if (typeof publicKey !== 'string') {
    return crypto.subtle.importKey('jwk', publicKey, { name: 'Ed25519' }, false, ['verify']);
  }
  const trimmed = publicKey.trim();
  if (trimmed.startsWith('{')) {
    const jwk = JSON.parse(trimmed)              ;
    return crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
  }
  const keyData = trimmed.startsWith('ed25519:') ? trimmed.slice('ed25519:'.length) : trimmed;
  const bytes = base64ToBytes(keyData);
  const spkiBytes = bytes.length === 32 ? buildSpkiFromRawPublicKey(bytes) : bytes;
  return crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
}

// ---------------------------------------------------------------------------
// WebCrypto Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204) Keypair, Signing, Verification
// ---------------------------------------------------------------------------

let cachedMlDsa65Support                 = null;

function cleanJwk                      (raw   )    {
  const out                          = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== undefined) out[k] = v;
  }
  return out     ;
}

/**
 * Checks whether the current WebCrypto runtime natively supports NIST FIPS 204
 * `ML-DSA-65` (e.g. Cloudflare Workers with `webcrypto_modern_algorithms`).
 * Never fakes support on runtimes that lack ML-DSA-65 (such as Node 22).
 */
export async function isMlDsa65Supported()                   {
  if (cachedMlDsa65Support !== null) return cachedMlDsa65Support;
  try {
    const subtleCtor = (globalThis                                                                           )
      .SubtleCrypto;
    if (subtleCtor && typeof subtleCtor.supports === 'function') {
      const canSign = subtleCtor.supports('sign', 'ML-DSA-65');
      const canVerify = subtleCtor.supports('verify', 'ML-DSA-65');
      cachedMlDsa65Support = Boolean(canSign && canVerify);
      return cachedMlDsa65Support;
    }
    await crypto.subtle.generateKey(
      { name: 'ML-DSA-65' }                       ,
      false,
      ['sign', 'verify'],
    );
    cachedMlDsa65Support = true;
    return true;
  } catch {
    cachedMlDsa65Support = false;
    return false;
  }
}

export async function importMlDsa65PrivateKey(
  privateKey                          ,
)                     {
  const alg = { name: 'ML-DSA-65' }                       ;
  if (typeof privateKey !== 'string') {
    return crypto.subtle.importKey('jwk', cleanJwk(privateKey), alg, false, ['sign']);
  }
  const trimmed = privateKey.trim();
  if (trimmed.startsWith('{')) {
    const jwk = cleanJwk(JSON.parse(trimmed)                   );
    return crypto.subtle.importKey('jwk', jwk, alg, false, ['sign']);
  }
  const pkcs8Bytes = base64ToBytes(trimmed);
  return crypto.subtle.importKey('pkcs8', pkcs8Bytes                , alg, false, ['sign']);
}

export async function importMlDsa65PublicKey(
  publicKey                          ,
  extractable = false,
)                     {
  const alg = { name: 'ML-DSA-65' }                       ;
  if (typeof publicKey !== 'string') {
    return crypto.subtle.importKey('jwk', cleanJwk(publicKey), alg, extractable, ['verify']);
  }
  const trimmed = publicKey.trim();
  if (trimmed.startsWith('{')) {
    const jwk = cleanJwk(JSON.parse(trimmed)                   );
    return crypto.subtle.importKey('jwk', jwk, alg, extractable, ['verify']);
  }
  const keyData = trimmed.startsWith('mldsa65:') ? trimmed.slice('mldsa65:'.length) : trimmed;
  const spkiBytes = base64ToBytes(keyData);
  return crypto.subtle.importKey('spki', spkiBytes                , alg, extractable, ['verify']);
}

/**
 * Generates a NIST FIPS 204 `ML-DSA-65` keypair via WebCrypto (requires runtime support
 * such as Cloudflare Workers `webcrypto_modern_algorithms`).
 */
export async function generateMlDsa65Keypair()                          {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ML-DSA-65' }                       ,
    true,
    ['sign', 'verify'],
  ))                 ;

  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privateKeyJwk = cleanJwk(
    (await crypto.subtle.exportKey('jwk', pair.privateKey))                   ,
  );
  const publicKeyJwk = cleanJwk(
    (await crypto.subtle.exportKey('jwk', pair.publicKey))                   ,
  );

  const privateKeyB64 = bytesToBase64(pkcs8);
  const publicKeyB64 = bytesToBase64(spki);
  const keyId = `mldsa65:${sha256Hex(spki).slice(0, 16)}`;

  return {
    privateKeyB64,
    publicKeyB64,
    keyId,
    privateKeyJwk,
    publicKeyJwk,
  };
}

/**
 * Generates an Ed25519 keypair using WebCrypto.
 * Returns base64 PKCS8 private key, base64 SPKI public key, self-verifying keyId
 * (`ed25519:<base64url-spki>`), and JWK exports.
 */
export async function generateEd25519Keypair()                          {
  const pair = (await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify'],
  ))                 ;

  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privateKeyJwk = cleanJwk((await crypto.subtle.exportKey('jwk', pair.privateKey))              );
  const publicKeyJwk = cleanJwk((await crypto.subtle.exportKey('jwk', pair.publicKey))              );

  const privateKeyB64 = bytesToBase64(pkcs8);
  const publicKeyB64 = bytesToBase64(spki);
  const keyId = `ed25519:${bytesToBase64Url(spki)}`;

  return {
    privateKeyB64,
    publicKeyB64,
    keyId,
    privateKeyJwk,
    publicKeyJwk,
  };
}

/**
 * Signs an OpenVEX document over its canonical sorted JSON payload (excluding `signature`)
 * using WebCrypto Ed25519, and optionally attaches a NIST FIPS 204 `ML-DSA-65` co-signature
 * inside `signature.pqc` over the exact same canonical payload (100% backward-compatible
 * with Ed25519-only verifiers).
 */
export async function signOpenVex(
  doc                 ,
  privateKeyB64                     ,
  keyId        ,
  signedAt         ,
  pqcOpts                    ,
)                           {
  const resolvedSignedAt = signedAt ?? new Date().toISOString();
  const key = await importPrivateKey(privateKeyB64);
  const unsignedDoc = stripSignature(doc);
  const payloadBytes = utf8ToBytes(canonicalJson(unsignedDoc));
  const signatureBuffer = await crypto.subtle.sign('Ed25519', key, payloadBytes                );
  const signatureValue = bytesToBase64Url(new Uint8Array(signatureBuffer));

  let pqcBlock                               ;
  if (pqcOpts) {
    const supported = await isMlDsa65Supported();
    if (!supported) {
      if (pqcOpts.requirePqc) {
        throw new Error('Runtime does not support WebCrypto ML-DSA-65 signing');
      }
    } else {
      const pqcKey = await importMlDsa65PrivateKey(pqcOpts.privateKey);
      const pqcSigBuf = await crypto.subtle.sign(
        'ML-DSA-65',
        pqcKey,
        payloadBytes                ,
      );
      pqcBlock = {
        algorithm: 'ML-DSA-65',
        standard: 'NIST FIPS 204',
        keyId: pqcOpts.keyId,
        ...(pqcOpts.publicKeySpkiB64 ? { publicKeySpkiB64: pqcOpts.publicKeySpkiB64 } : {}),
        value: bytesToBase64Url(new Uint8Array(pqcSigBuf)),
        signedAt: resolvedSignedAt,
      };
    }
  }

  return {
    ...unsignedDoc,
    signature: {
      algorithm: 'Ed25519',
      keyId,
      value: signatureValue,
      signedAt: resolvedSignedAt,
      ...(pqcBlock ? { pqc: pqcBlock } : {}),
    },
  };
}

/**
 * Verifies an OpenVEX document's primary Ed25519 signature AND, when `signature.pqc`
 * (`ML-DSA-65`) is present, verifies the FIPS 204 post-quantum co-signature whenever
 * the local WebCrypto runtime supports it. Transparently reports
 * `pqcVerified: "runtime_unsupported"` rather than faking verification on Node 22.
 */
export async function verifyOpenVexHybrid(
  doc                 ,
  opts    
                                           
                                            
   ,
)                                           {
  if (!doc || typeof doc !== 'object' || !doc.signature) {
    return {
      valid: false,
      ed25519Verified: false,
      pqcPresent: false,
      pqcVerified: 'not_present',
      reason: 'Missing OpenVEX signature block',
    };
  }
  const sig = doc.signature;
  if (sig.algorithm !== 'Ed25519' || !sig.value || !sig.keyId) {
    return {
      valid: false,
      ed25519Verified: false,
      pqcPresent: Boolean(sig.pqc),
      pqcAlgorithm: sig.pqc?.algorithm,
      pqcKeyId: sig.pqc?.keyId,
      pqcVerified: sig.pqc ? 'runtime_unsupported' : 'not_present',
      reason: 'Malformed Ed25519 signature block',
    };
  }

  const payloadBytes = utf8ToBytes(canonicalJson(stripSignature(doc)));

  let ed25519Verified = false;
  try {
    const keySource                             =
      opts?.ed25519PublicKey !== undefined
        ? opts.ed25519PublicKey
        : sig.keyId.startsWith('ed25519:')
          ? sig.keyId
          : null;
    if (keySource) {
      const key = await importPublicKey(keySource);
      const sigBytes = base64UrlToBytes(sig.value);
      ed25519Verified = await crypto.subtle.verify(
        'Ed25519',
        key,
        sigBytes                ,
        payloadBytes                ,
      );
    }
  } catch {
    ed25519Verified = false;
  }

  const pqc = sig.pqc;
  if (!pqc) {
    return {
      valid: ed25519Verified,
      ed25519Verified,
      pqcPresent: false,
      pqcVerified: 'not_present',
      ...(ed25519Verified ? {} : { reason: 'Ed25519 signature verification failed' }),
    };
  }

  let pqcSigBytes                    = null;
  try {
    if (pqc.value) pqcSigBytes = base64UrlToBytes(pqc.value);
  } catch {
    pqcSigBytes = null;
  }

  if (pqc.algorithm !== 'ML-DSA-65' || !pqc.value || !pqc.keyId || !pqcSigBytes) {
    return {
      valid: false,
      ed25519Verified,
      pqcPresent: true,
      pqcAlgorithm: pqc.algorithm,
      pqcKeyId: pqc.keyId,
      pqcVerified: false,
      reason: 'Malformed ML-DSA-65 co-signature block',
    };
  }

  const pqcSupported = await isMlDsa65Supported();
  if (!pqcSupported) {
    return {
      valid: ed25519Verified,
      ed25519Verified,
      pqcPresent: true,
      pqcAlgorithm: pqc.algorithm,
      pqcKeyId: pqc.keyId,
      pqcSignatureBytes: pqcSigBytes.byteLength,
      pqcVerified: 'runtime_unsupported',
      ...(ed25519Verified ? {} : { reason: 'Ed25519 signature verification failed' }),
    };
  }

  let pqcVerified                        = false;
  try {
    const pqcKeySource                                  =
      opts?.pqcPublicKey !== undefined
        ? opts.pqcPublicKey
        : pqc.publicKeySpkiB64
          ? pqc.publicKeySpkiB64
          : null;
    if (pqcKeySource) {
      const pqcPubKey = await importMlDsa65PublicKey(pqcKeySource);
      pqcVerified = await crypto.subtle.verify(
        'ML-DSA-65',
        pqcPubKey,
        pqcSigBytes                ,
        payloadBytes                ,
      );
    }
  } catch {
    pqcVerified = false;
  }

  const valid = ed25519Verified && pqcVerified === true;
  return {
    valid,
    ed25519Verified,
    pqcPresent: true,
    pqcAlgorithm: pqc.algorithm,
    pqcKeyId: pqc.keyId,
    pqcSignatureBytes: pqcSigBytes.byteLength,
    pqcVerified,
    ...(!ed25519Verified
      ? { reason: 'Ed25519 signature verification failed' }
      : pqcVerified !== true
        ? { reason: 'ML-DSA-65 post-quantum co-signature verification failed' }
        : {}),
  };
}

/**
 * Verifies an Ed25519-signed (and optionally ML-DSA-65 hybrid-signed) OpenVEX document
 * over its canonical sorted JSON payload.
 * If `publicKeyB64` is omitted, extracts the Ed25519 public key from a self-verifying
 * `doc.signature.keyId` (`ed25519:<base64url-spki-or-raw>`).
 */
export async function verifyOpenVex(
  doc                 ,
  publicKeyB64                      ,
  pqcPublicKey                           ,
)                   {
  const res = await verifyOpenVexHybrid(doc, {
    ...(publicKeyB64 !== undefined ? { ed25519PublicKey: publicKeyB64 } : {}),
    ...(pqcPublicKey !== undefined ? { pqcPublicKey } : {}),
  });
  return res.valid;
}
