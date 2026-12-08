/**
 * CycloneDX 1.6 JSON SBOM generator (zero dependencies).
 */

import { SCAN_LIMITS, SCHEMA_VERSIONS } from './types.js';
                                                                                   
import { deduplicateComponents, parseLockfile, parseSpdxSbom } from './lockfiles.js';
import { utf8ToBytes } from './crypto-utils.js';

                                      
                     
                        
                   
                       
 

function mapScopeToCycloneDx(scope                        )                              {
  switch (scope) {
    case 'prod':
    case 'unknown':
      return 'required';
    case 'optional':
      return 'optional';
    case 'dev':
      return 'excluded';
  }
}

function buildRootRepoPurl(repoFullName        , releaseTag        )                     {
  const parts = repoFullName.split('/').filter((p) => p.length > 0);
  if (parts.length < 2) return undefined;
  const owner = parts[0] ?? '';
  const repo = parts.slice(1).join('/');
  return `pkg:github/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}@${encodeURIComponent(releaseTag)}`;
}

/**
 * Generates a valid CycloneDX 1.6 JSON SBOM from normalized PurlComponents.
 */
export function generateCycloneDxSbom(
  repoFullName        ,
  releaseTag        ,
  components                 ,
  options                      ,
)                {
  const normalized = deduplicateComponents(components);
  const timestamp = options?.timestamp ?? new Date().toISOString();
  const serialNumber = options?.serialNumber ?? `urn:uuid:${crypto.randomUUID()}`;
  const version = options?.version ?? 1;
  const toolVersion = options?.toolVersion ?? '1.0.0';
  const rootPurl = buildRootRepoPurl(repoFullName, releaseTag);

  const cdxComponents                       = normalized.map((comp) => {
    const out                     = {
      type: 'library',
      name: comp.name,
      version: comp.version,
      purl: comp.purl,
      scope: mapScopeToCycloneDx(comp.scope),
      properties: [
        { name: 'cra-switch:ecosystem', value: comp.ecosystem },
        { name: 'cra-switch:scope', value: comp.scope },
        { name: 'cra-switch:sourceFile', value: comp.sourceFile },
      ],
    };
    if (comp.namespace) {
      out.group = comp.namespace;
    }
    return out;
  });

  return {
    bomFormat: 'CycloneDX',
    specVersion: SCHEMA_VERSIONS.cyclonedx,
    serialNumber,
    version,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: 'cra-switch',
            version: toolVersion,
          },
        ],
      },
      component: {
        type: 'application',
        name: repoFullName,
        version: releaseTag,
        ...(rootPurl ? { purl: rootPurl } : {}),
      },
    },
    components: cdxComponents,
  };
}

/**
 * Lightweight structural validator for CycloneDX 1.6 SBOMs.
 */
export function validateCycloneDxSbom(sbom         )                                       {
  const errors           = [];
  if (!sbom || typeof sbom !== 'object') {
    return { valid: false, errors: ['SBOM must be a JSON object'] };
  }
  const doc = sbom                           ;
  if (doc.bomFormat !== 'CycloneDX') errors.push('bomFormat must be "CycloneDX"');
  if (doc.specVersion !== '1.6') errors.push('specVersion must be "1.6"');
  if (typeof doc.serialNumber !== 'string' || !doc.serialNumber.startsWith('urn:uuid:')) {
    errors.push('serialNumber must be a valid urn:uuid: string');
  }
  if (typeof doc.version !== 'number' || doc.version < 1) {
    errors.push('version must be a positive integer');
  }
  if (!doc.metadata || typeof doc.metadata !== 'object') {
    errors.push('metadata object is required');
  }
  if (!Array.isArray(doc.components)) {
    errors.push('components must be an array');
  }
  return { valid: errors.length === 0, errors };
}

                                    
                               
                              
 

/**
 * Auto-detects and parses a CycloneDX 1.6 or SPDX 2.3 JSON SBOM payload,
 * enforcing `SCAN_LIMITS.maxLockfileBytes`.
 */
export function parseSbomPayload(
  rawJson        ,
  contentType         ,
  sourceFile         ,
)                    {
  const byteLength = utf8ToBytes(rawJson).byteLength;
  if (byteLength > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `SBOM payload exceeds SCAN_LIMITS.maxLockfileBytes (${byteLength} > ${SCAN_LIMITS.maxLockfileBytes})`,
    );
  }

  let parsed         ;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(
      `Invalid SBOM JSON payload: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('SBOM payload must be a JSON object');
  }

  const obj = parsed                           ;
  const ct = (contentType ?? '').toLowerCase();

  const isCycloneDx =
    obj.bomFormat === 'CycloneDX' ||
    (ct.includes('cyclonedx') && Array.isArray(obj.components));
  const isSpdx =
    (typeof obj.spdxVersion === 'string' && obj.spdxVersion.toUpperCase().startsWith('SPDX-')) ||
    obj.SPDXID === 'SPDXRef-DOCUMENT' ||
    (ct.includes('spdx') && Array.isArray(obj.packages));

  if (isCycloneDx) {
    return {
      format: 'cyclonedx',
      components: parseLockfile({
        path: sourceFile ?? 'cyclonedx.json',
        kind: 'cyclonedx.json',
        content: rawJson,
      }),
    };
  }

  if (isSpdx) {
    return {
      format: 'spdx',
      components: parseSpdxSbom(rawJson, sourceFile ?? 'spdx.json'),
    };
  }

  throw new Error(
    'Unrecognized SBOM payload: expected CycloneDX JSON (bomFormat: "CycloneDX") or SPDX JSON (spdxVersion: "SPDX-2.x")',
  );
}
