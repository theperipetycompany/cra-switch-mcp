                                                      
             
                   
                    
                
             
                  
               
                
               
                  
                       
                
                 
                                 
import { ENISA_SRP_PORTAL_URL, LEGAL_DISCLAIMER, SCAN_LIMITS } from './core/types.js';
import {
  deriveRepoStatusLevel,
  detectLockfileKind as coreDetectLockfileKind,
  generateCycloneDxSbom as coreGenerateCycloneDxSbom,
  generateEnisaWorksheetStandalone,
  matchExploits as coreMatchExploits,
  parseCraVexConfig,
  parseLockfile as coreParseLockfile,
  parseSbomPayload,
  resolveAlertTriageState,
  verifyOpenVex as coreVerifyOpenVex,
} from './core/index.js';
import { verifyEd25519VexDocument } from './crypto.js';
                                                  
import {
  fetchVexDocument,
  scanLockfileRemote,
  validateRepoSegment,
} from './http-client.js';
import { BUNDLED_KEV_FEED } from './kev-baseline.js';

export { verifyEd25519VexDocument } from './crypto.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05'         ;

export const MCP_SERVER_INFO = {
  name: '@craswitch/mcp-server',
  version: '2.0.0',
}         ;

const VALID_VEX_JUSTIFICATIONS = new Set                      ([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
]);

                                 
                 
                              
                 
                                   
 

                               
               
                  
                 
 

                                  
                 
                             
                   
                       
 

                                    
               
                      
                
                   
                                        
                       
                                   
    
 

                                    
                                                 
                                              
                    
 

                                      
                                                                                                 
                                                           
                          
                         
                       
                                
                     
                  
                                
                                 
                      
                                                                                 
 

                                   
                          
                        
                     
                                         
                                    
                   
                    
                    
 

export const MCP_TOOLS                               = [
  {
    name: 'craswitch_scan_lockfile',
    description:
      'Scan a dependency lockfile or SBOM via POST /api/v1/scan (when baseUrl is provided) or local @cra-switch/core fallback. Returns CycloneDX PURL count, matched KEV/EUVD advisories, and 4-state triage status (triage_required on raw matches — never starts 24h statutory clock automatically — or clean).',
    inputSchema: {
      type: 'object',
      properties: {
        kind: {
          type: 'string',
          description:
            'Lockfile/SBOM kind or filename (e.g. "package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "requirements.txt", "poetry.lock", "pom.xml", "cyclonedx.json", "spdx.json").',
        },
        content: {
          type: 'string',
          description: 'Raw UTF-8 text content of the lockfile or SBOM.',
        },
        repo: {
          type: 'string',
          description: 'Optional repository slug (e.g. "acme-eu/payments-sdk").',
        },
        baseUrl: {
          type: 'string',
          description: 'Optional CRA-Switch API base URL for remote POST /api/v1/scan.',
        },
      },
      required: ['kind', 'content'],
      additionalProperties: false,
    },
  },
  {
    name: 'craswitch_init_vex',
    description:
      'Scaffold a valid .cra-vex.json v2 configuration file (with empty suppressions and triageEvents arrays) for EU CRA Article 14 compliance.',
    inputSchema: {
      type: 'object',
      properties: {
        repo: {
          type: 'string',
          description: 'Repository identifier (e.g. "acme-eu/payments-sdk").',
        },
        securityEmail: {
          type: 'string',
          description: 'Security contact email for internal triage alerts (e.g. "security@example.eu").',
        },
        coordinatorCsirt: {
          type: 'string',
          description: 'Optional coordinator CSIRT (e.g. "BSI (DE)", "ANSSI (FR)").',
        },
        euMemberStates: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of ISO-3166 EU Member State codes where the product is distributed (e.g. ["DE", "FR", "NL"]).',
        },
      },
      required: ['repo', 'securityEmail'],
      additionalProperties: false,
    },
  },
  {
    name: 'craswitch_add_suppression',
    description:
      'Append a spec-compliant OpenVEX not_affected suppression AND an auditable triageEvents timestamp entry to .cra-vex.json v2.',
    inputSchema: {
      type: 'object',
      properties: {
        cveId: {
          type: 'string',
          description: 'Vulnerability identifier (e.g. "CVE-2021-23337" or "EUVD-2025-55182").',
        },
        purl: {
          type: 'string',
          description: 'Affected component PURL (e.g. "pkg:npm/lodash@4.17.20").',
        },
        justification: {
          type: 'string',
          enum: [
            'component_not_present',
            'vulnerable_code_not_present',
            'vulnerable_code_not_in_execute_path',
            'vulnerable_code_cannot_be_controlled_by_adversary',
            'inline_mitigations_already_exist',
          ],
          description: 'Standard OpenVEX v0.2.0 not_affected justification label.',
        },
        impactStatement: {
          type: 'string',
          description: 'Human-readable engineering rationale explaining why the product is not affected.',
        },
        existingVexJson: {
          type: 'string',
          description: 'Optional existing .cra-vex.json file text to update in place.',
        },
        triagedBy: {
          type: 'string',
          description: 'Optional identifier of the engineer/security reviewer performing triage.',
        },
        detectedAt: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp when the vulnerability was first detected.',
        },
        expiresAt: {
          type: 'string',
          description: 'Optional ISO-8601 expiry timestamp for the suppression.',
        },
      },
      required: ['cveId', 'purl', 'justification', 'impactStatement'],
      additionalProperties: false,
    },
  },
  {
    name: 'craswitch_draft_enisa_srp',
    description:
      'Generate a 1:1 ENISA SRP manual web-form copy-paste worksheet AND parallel EU CRA Article 14(8) customer notification advisory draft. Never auto-submits to ENISA.',
    inputSchema: {
      type: 'object',
      properties: {
        cveId: {
          type: 'string',
          description: 'Confirmed vulnerability identifier (e.g. "CVE-2025-55182").',
        },
        confirmedAt: {
          type: 'string',
          description: 'ISO-8601 timestamp when vendor explicitly confirmed active exploitation (starts 24h/72h/14d statutory clock).',
        },
        memberStates: {
          type: 'array',
          items: { type: 'string' },
          description: 'EU Member States where the affected product is distributed (e.g. ["DE", "FR"]).',
        },
        productName: {
          type: 'string',
          description: 'Optional product/repository identifier (e.g. "acme-eu/legacy-gateway").',
        },
        releaseVersion: {
          type: 'string',
          description: 'Optional affected release tag/version (e.g. "v1.9.3").',
        },
        coordinatorCsirt: {
          type: 'string',
          description: 'Optional designated Coordinator CSIRT (e.g. "BSI (DE)").',
        },
        affectedPurls: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of affected production PURLs.',
        },
        detectedAt: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp when dependency match was initially detected.',
        },
        mitigationStatus: {
          type: 'string',
          description: 'Optional current mitigation/patch status description.',
        },
        stage: {
          type: 'string',
          enum: ['early_warning_24h', 'detailed_notification_72h', 'final_report_14d'],
          description: 'Optional Article 14 notification stage (defaults to early_warning_24h).',
        },
      },
      required: ['cveId', 'confirmedAt', 'memberStates'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_vex_signature',
    description:
      'Fetch /.well-known/vex.json?repo=<org>/<repo> and cryptographically verify its Ed25519 signature via WebCrypto.',
    inputSchema: {
      type: 'object',
      properties: {
        org: {
          type: 'string',
          description: 'Repository owner or organization slug.',
        },
        repo: {
          type: 'string',
          description: 'Repository name.',
        },
        baseUrl: {
          type: 'string',
          description: 'Optional CRA-Switch API base URL.',
        },
        publicKey: {
          type: 'string',
          description:
            'Optional Ed25519 public key (base64 SPKI, ed25519:<base64url>, PEM, or JWK JSON). Auto-discovered from document or response headers if omitted.',
        },
      },
      required: ['org', 'repo'],
      additionalProperties: false,
    },
  },
  {
    name: 'scan_lockfile_kev',
    description:
      'Legacy alias: parse a dependency lockfile and check active CISA KEV / ENISA EUVD exploit status locally via @cra-switch/core (or remotely via POST /api/v1/scan when baseUrl is provided).',
    inputSchema: {
      type: 'object',
      properties: {
        filename: {
          type: 'string',
          description:
            'Lockfile filename or path (e.g. "package-lock.json", "Cargo.lock", "requirements.txt", "go.sum", "pom.xml", "pnpm-lock.yaml", "poetry.lock").',
        },
        content: {
          type: 'string',
          description: 'Raw text content of the lockfile.',
        },
        baseUrl: {
          type: 'string',
          description: 'Optional CRA-Switch API base URL for remote /api/v1/scan execution.',
        },
      },
      required: ['filename', 'content'],
      additionalProperties: false,
    },
  },
];

const DEFAULT_CORE_ADAPTER                      = {
  detectLockfileKind: coreDetectLockfileKind,
  parseLockfile: coreParseLockfile,
  generateCycloneDxSbom: coreGenerateCycloneDxSbom,
  matchExploits: coreMatchExploits,
  verifyOpenVex: coreVerifyOpenVex,
};

function resolveCoreAdapter(opts                   )                      {
  return opts?.coreAdapter ?? DEFAULT_CORE_ADAPTER;
}

function makeRpcError(
  id                        ,
  code        ,
  message        ,
  data          ,
)                  {
  const err               = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id, error: err };
}

function makeToolResult(
  payload                         ,
  isError = false,
)                    {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    ...(isError ? { isError: true } : {}),
  };
}

function asObject(value         )                                 {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value                           ;
  }
  return null;
}

function asStringArray(value         )           {
  if (!Array.isArray(value)) return [];
  return value
    .filter((v)              => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim());
}

async function runLockfileOrSbomScan(
  params   
                     
                    
                  
                     
                          
   ,
  opts                  ,
)                             {
  const filename = params.filename.trim();
  const content = params.content;
  if (!filename) {
    throw new Error('Missing required lockfile "kind" / "filename".');
  }
  if (!content) {
    throw new Error('Missing required argument "content".');
  }

  const byteLen = new TextEncoder().encode(content).byteLength;
  if (byteLen > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `Lockfile "${filename}" exceeds maximum allowed size (${byteLen} > ${SCAN_LIMITS.maxLockfileBytes} bytes).`,
    );
  }

  const repoFullName = params.repo?.trim() || `local/${filename}`;
  const remoteBaseUrl = params.baseUrl?.trim() || undefined;
  let remoteError                    ;

  if (remoteBaseUrl) {
    try {
      const remote = await scanLockfileRemote(
        { filename, content, baseUrl: remoteBaseUrl },
        opts.fetchImpl ?? fetch,
        opts.timeoutMs,
      );
      if (params.legacyShape) {
        return makeToolResult({
          mode: 'remote',
          filename,
          endpoint: remote.endpoint,
          httpStatus: remote.httpStatus,
          scan: remote.result,
          legalDisclaimer: LEGAL_DISCLAIMER,
        });
      }
      const remoteObj = asObject(remote.result) ?? {};
      const remoteMatches = Array.isArray(remoteObj.activeMatches)
        ? remoteObj.activeMatches
        : Array.isArray(remoteObj.matches)
          ? remoteObj.matches
          : [];
      const triageState = remoteMatches.length > 0 ? 'triage_required' : 'clean';
      return makeToolResult({
        mode: 'remote',
        repo: repoFullName,
        kind: filename,
        endpoint: remote.endpoint,
        httpStatus: remote.httpStatus,
        status: triageState,
        triageState,
        statutoryClockStarted: false,
        componentCount: Number(remoteObj.componentCount ?? 0),
        matchedCount: remoteMatches.length,
        triageRequiredCount: remoteMatches.length,
        matches: remoteMatches,
        scan: remote.result,
        legalDisclaimer: LEGAL_DISCLAIMER,
      });
    } catch (err) {
      if (params.legacyShape) throw err;
      remoteError = err instanceof Error ? err.message : String(err);
    }
  }

  const core = resolveCoreAdapter(opts);
  const kind = core.detectLockfileKind(filename);
  if (!kind) {
    throw new Error(
      `Unsupported lockfile/SBOM "${filename}". Supported: package-lock.json, pnpm-lock.yaml, Cargo.lock, go.sum, requirements.txt, poetry.lock, pom.xml, cyclonedx.json, spdx.json.`,
    );
  }

  let components                 ;
  if (kind === 'spdx.json' || kind === 'cyclonedx.json') {
    components = parseSbomPayload(content, undefined, filename).components;
  } else {
    components = core.parseLockfile({ path: filename, kind, content });
  }

  const nowIso = new Date().toISOString();
  const sbom = core.generateCycloneDxSbom(repoFullName, 'unreleased', components);
  const feedItems = [...(opts.feedItems ?? BUNDLED_KEV_FEED)];
  const matches = core.matchExploits(components, feedItems);
  const activeMatches = matches.filter((m) => !m.suppressed);

  // CRITICAL GUARDRAIL: raw lockfile matches ALWAYS enter `triage_required` (never 24h statutory clock)
  const triagedAlerts = activeMatches.map((match) => {
    const resolved = resolveAlertTriageState(match, [], [], nowIso);
    return {
      vulnId: match.vulnId,
      cveId: match.cveId ?? null,
      euvdId: match.euvdId ?? null,
      sources: match.sources,
      matchedPurls: match.matchedComponents.map((c) => c.purl),
      summary: match.summary,
      triageState: resolved.triageState,
      detectedAt: resolved.detectedAt,
      triageSlaDueAt: resolved.triageSlaDueAt,
      statutoryClockStarted: resolved.statutoryClockStarted,
    };
  });

  const status = deriveRepoStatusLevel(
    triagedAlerts.map((a) => ({ triageState: a.triageState, status: 'open' })),
    0,
    true,
  );

  return makeToolResult({
    mode: remoteError ? 'local_fallback' : 'local',
    ...(remoteError ? { remoteFallbackReason: remoteError } : {}),
    repo: repoFullName,
    filename,
    kind,
    lockfileKind: kind,
    status,
    triageState: status,
    statutoryClockStarted: false,
    componentCount: sbom.components.length,
    productionComponentCount: components.filter((c) => c.scope !== 'dev').length,
    activeKevCount: activeMatches.length,
    matchedCount: activeMatches.length,
    triageRequiredCount: triagedAlerts.filter((a) => a.triageState === 'triage_required').length,
    matches: activeMatches,
    triagedAlerts,
    sbomSummary: {
      bomFormat: sbom.bomFormat,
      specVersion: sbom.specVersion,
      serialNumber: sbom.serialNumber,
    },
    legalDisclaimer: LEGAL_DISCLAIMER,
  });
}

async function callInitVex(args                         )                             {
  const repo = typeof args.repo === 'string' ? args.repo.trim() : '';
  const securityEmail = typeof args.securityEmail === 'string' ? args.securityEmail.trim() : '';
  if (!repo) {
    throw new Error('Missing required argument "repo".');
  }
  if (!securityEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(securityEmail)) {
    throw new Error('Invalid "securityEmail": expected a valid email address.');
  }

  const coordinatorCsirt =
    typeof args.coordinatorCsirt === 'string' && args.coordinatorCsirt.trim().length > 0
      ? args.coordinatorCsirt.trim()
      : undefined;
  const euMemberStates = asStringArray(args.euMemberStates).map((s) => s.toUpperCase());

  const config                   = {
    version: '2',
    securityContactEmail: securityEmail,
    ...(coordinatorCsirt ? { coordinatorCsirt } : {}),
    ...(euMemberStates.length > 0 ? { euMemberStatesDistributed: euMemberStates } : {}),
    suppressions: [],
    triageEvents: [],
  };

  const json = `${JSON.stringify(config, null, 2)}\n`;
  // Validate with @cra-switch/core parser to guarantee schema conformance
  const validated = parseCraVexConfig(json, '.cra-vex.json');

  return makeToolResult({
    path: '.cra-vex.json',
    repo,
    config: validated,
    json,
    legalDisclaimer: LEGAL_DISCLAIMER,
  });
}

async function callAddSuppression(args                         )                             {
  const cveId = typeof args.cveId === 'string' ? args.cveId.trim().toUpperCase() : '';
  const purl = typeof args.purl === 'string' ? args.purl.trim() : '';
  const justification = typeof args.justification === 'string' ? args.justification.trim() : '';
  const impactStatement = typeof args.impactStatement === 'string' ? args.impactStatement.trim() : '';

  if (!cveId) throw new Error('Missing required argument "cveId".');
  if (!purl || !purl.startsWith('pkg:')) {
    throw new Error('Invalid "purl": expected a Package URL starting with "pkg:".');
  }
  if (!VALID_VEX_JUSTIFICATIONS.has(justification                        )) {
    throw new Error(
      `Invalid "justification": expected one of ${Array.from(VALID_VEX_JUSTIFICATIONS).join(', ')}.`,
    );
  }
  if (!impactStatement) {
    throw new Error('Missing required argument "impactStatement".');
  }

  let baseConfig                   = {
    version: '2',
    suppressions: [],
    triageEvents: [],
  };

  if (typeof args.existingVexJson === 'string' && args.existingVexJson.trim().length > 0) {
    const parsed = parseCraVexConfig(args.existingVexJson, '.cra-vex.json');
    baseConfig = {
      ...parsed,
      version: '2',
      suppressions: [...parsed.suppressions],
      triageEvents: [...(parsed.triageEvents ?? [])],
    };
  }

  const nowIso = new Date().toISOString();
  const detectedAt =
    typeof args.detectedAt === 'string' && !Number.isNaN(Date.parse(args.detectedAt))
      ? new Date(Date.parse(args.detectedAt)).toISOString()
      : nowIso;
  const triagedBy =
    typeof args.triagedBy === 'string' && args.triagedBy.trim().length > 0
      ? args.triagedBy.trim()
      : 'mcp-operator';
  const expiresAt =
    typeof args.expiresAt === 'string' && args.expiresAt.trim().length > 0
      ? args.expiresAt.trim()
      : undefined;

  const newSuppression                 = {
    vulnerabilityId: cveId,
    purl,
    status: 'not_affected',
    justification: justification                        ,
    impactStatement,
    ...(expiresAt ? { expiresAt } : {}),
    sourcePath: '.cra-vex.json',
  };

  // Replace existing suppression for the exact same (vulnerabilityId, purl) or append
  const filteredSuppressions = baseConfig.suppressions.filter(
    (s) =>
      !(
        s.vulnerabilityId.toUpperCase() === cveId &&
        (s.purl ?? '').toLowerCase() === purl.toLowerCase()
      ),
  );
  filteredSuppressions.push(newSuppression);

  const newTriageEvent                    = {
    vulnerabilityId: cveId,
    purl,
    detectedAt,
    triagedAt: nowIso,
    determination: 'not_affected',
    triagedBy,
    note: impactStatement,
  };

  const updatedConfig                   = {
    ...baseConfig,
    version: '2',
    suppressions: filteredSuppressions,
    triageEvents: [...(baseConfig.triageEvents ?? []), newTriageEvent],
  };

  const json = `${JSON.stringify(updatedConfig, null, 2)}\n`;
  const validated = parseCraVexConfig(json, '.cra-vex.json');

  return makeToolResult({
    path: '.cra-vex.json',
    config: validated,
    json,
    addedSuppression: newSuppression,
    addedTriageEvent: newTriageEvent,
    legalDisclaimer: LEGAL_DISCLAIMER,
  });
}

async function callDraftEnisaSrp(args                         )                             {
  const cveId = typeof args.cveId === 'string' ? args.cveId.trim().toUpperCase() : '';
  const confirmedAt = typeof args.confirmedAt === 'string' ? args.confirmedAt.trim() : '';
  const memberStates = asStringArray(args.memberStates).map((s) => s.toUpperCase());

  if (!cveId) throw new Error('Missing required argument "cveId".');
  if (!confirmedAt || Number.isNaN(Date.parse(confirmedAt))) {
    throw new Error('Invalid "confirmedAt": expected a valid ISO-8601 timestamp.');
  }
  if (memberStates.length === 0) {
    throw new Error('Missing required argument "memberStates": provide at least one EU Member State code.');
  }

  const validStages = new Set            ([
    'early_warning_24h',
    'detailed_notification_72h',
    'final_report_14d',
  ]);
  const stage =
    typeof args.stage === 'string' && validStages.has(args.stage              )
      ? (args.stage              )
      : 'early_warning_24h';

  const result = generateEnisaWorksheetStandalone({
    cveId,
    confirmedAt,
    memberStates,
    productName: typeof args.productName === 'string' ? args.productName : undefined,
    releaseVersion: typeof args.releaseVersion === 'string' ? args.releaseVersion : undefined,
    coordinatorCsirt: typeof args.coordinatorCsirt === 'string' ? args.coordinatorCsirt : undefined,
    affectedPurls: asStringArray(args.affectedPurls),
    detectedAt: typeof args.detectedAt === 'string' ? args.detectedAt : undefined,
    mitigationStatus: typeof args.mitigationStatus === 'string' ? args.mitigationStatus : undefined,
    stage,
  });

  return makeToolResult({
    autoSubmitted: false,
    stage: result.webFormWorksheet.stage ?? stage,
    submissionUrl: ENISA_SRP_PORTAL_URL,
    webFormWorksheet: {
      ...result.webFormWorksheet,
      stage: result.webFormWorksheet.stage ?? stage,
    },
    webFormWorksheetMarkdown: result.webFormWorksheetMarkdown,
    article14_8Advisory: result.article14_8Advisory,
    legalDisclaimer: result.legalDisclaimer,
  });
}

async function callVerifyVexSignature(
  args                         ,
  opts                  ,
)                             {
  const defaultBaseUrl = opts.defaultBaseUrl ?? process.env.CRA_SWITCH_URL ?? 'https://craswitch.dev';
  const org = validateRepoSegment(args.org, 'org');
  const repo = validateRepoSegment(args.repo, 'repo');
  const explicitKey = typeof args.publicKey === 'string' ? args.publicKey : undefined;

  const fetched = await fetchVexDocument(
    {
      org,
      repo,
      baseUrl: typeof args.baseUrl === 'string' ? args.baseUrl : undefined,
    },
    defaultBaseUrl,
    opts.fetchImpl ?? fetch,
    opts.timeoutMs,
  );

  const keyCandidate = explicitKey ?? fetched.publicKeyHeader;
  let verification = await verifyEd25519VexDocument(fetched.document, keyCandidate);

  if (!verification.valid && verification.reason?.includes('No Ed25519 public key')) {
    try {
      const core = resolveCoreAdapter(opts);
      if (core.verifyOpenVex) {
        const coreOk = await core.verifyOpenVex(fetched.document, keyCandidate);
        if (coreOk) {
          verification = {
            ...verification,
            valid: true,
            reason: undefined,
          };
        }
      }
    } catch {
      // Keep standalone verification reason
    }
  }

  return makeToolResult(
    {
      org,
      repo,
      url: fetched.url,
      httpStatus: fetched.httpStatus,
      valid: verification.valid,
      reason: verification.reason ?? null,
      algorithm: verification.algorithm ?? null,
      keyId: verification.keyId ?? null,
      signedAt: verification.signedAt ?? null,
      statementCount: verification.statementCount,
      documentId: fetched.document['@id'],
      author: fetched.document.author,
      statements: fetched.document.statements,
    },
    false,
  );
}

/**
 * Pure JSON-RPC 2.0 MCP request handler — exported for direct unit testing and stdio execution.
 * Returns `null` for JSON-RPC notifications (e.g. `notifications/initialized`).
 */
export async function handleMcpRequest(
  rawReq         ,
  opts                   = {},
)                                  {
  const reqObj = asObject(rawReq);
  if (!reqObj || reqObj.jsonrpc !== '2.0' || typeof reqObj.method !== 'string') {
    const id =
      reqObj && (typeof reqObj.id === 'string' || typeof reqObj.id === 'number')
        ? reqObj.id
        : null;
    return makeRpcError(id, -32600, 'Invalid Request: expected JSON-RPC 2.0 object with method.');
  }

  const method = reqObj.method;
  const hasId = Object.prototype.hasOwnProperty.call(reqObj, 'id') && reqObj.id !== undefined;
  const id                         =
    typeof reqObj.id === 'string' || typeof reqObj.id === 'number' ? reqObj.id : null;

  if (method === 'notifications/initialized' || (!hasId && method.startsWith('notifications/'))) {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: {},
        },
        serverInfo: MCP_SERVER_INFO,
      },
    };
  }

  if (method === 'ping') {
    return {
      jsonrpc: '2.0',
      id,
      result: {},
    };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: MCP_TOOLS,
      },
    };
  }

  if (method === 'tools/call') {
    const params = asObject(reqObj.params);
    if (!params || typeof params.name !== 'string') {
      return makeRpcError(id, -32602, 'Invalid params: "name" string is required.');
    }

    const toolName = params.name;
    const toolArgs = asObject(params.arguments) ?? {};

    const knownTool = MCP_TOOLS.some((t) => t.name === toolName);
    if (!knownTool) {
      return makeRpcError(id, -32602, `Unknown tool: "${toolName}".`);
    }

    try {
      let toolResult                   ;
      if (toolName === 'craswitch_scan_lockfile') {
        toolResult = await runLockfileOrSbomScan(
          {
            filename: String(toolArgs.kind ?? toolArgs.filename ?? ''),
            content: String(toolArgs.content ?? ''),
            repo: typeof toolArgs.repo === 'string' ? toolArgs.repo : undefined,
            baseUrl: typeof toolArgs.baseUrl === 'string' ? toolArgs.baseUrl : undefined,
            legacyShape: false,
          },
          opts,
        );
      } else if (toolName === 'craswitch_init_vex') {
        toolResult = await callInitVex(toolArgs);
      } else if (toolName === 'craswitch_add_suppression') {
        toolResult = await callAddSuppression(toolArgs);
      } else if (toolName === 'craswitch_draft_enisa_srp') {
        toolResult = await callDraftEnisaSrp(toolArgs);
      } else if (toolName === 'verify_vex_signature') {
        toolResult = await callVerifyVexSignature(toolArgs, opts);
      } else {
        toolResult = await runLockfileOrSbomScan(
          {
            filename: String(toolArgs.filename ?? ''),
            content: String(toolArgs.content ?? ''),
            baseUrl: typeof toolArgs.baseUrl === 'string' ? toolArgs.baseUrl : undefined,
            legacyShape: true,
          },
          opts,
        );
      }

      return {
        jsonrpc: '2.0',
        id,
        result: toolResult,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: '2.0',
        id,
        result: makeToolResult({ error: message }, true),
      };
    }
  }

  if (!hasId) {
    return null;
  }

  return makeRpcError(id, -32601, `Method not found: "${method}".`);
}

const HEADER_LINE_RE = /^[A-Za-z][A-Za-z0-9-]*:\s*/;

/**
 * Starts the JSON-RPC 2.0 MCP server over stdio (newline-delimited JSON, with
 * multi-header Content-Length LSP/MCP framing compatibility).
 */
export function startStdioServer(opts                   = {})                        {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stdout;
  const stderr = opts.stderr ?? process.stderr;

  let buffer = '';
  let chain                = Promise.resolve();

  const safeWriteError = (err         )       => {
    try {
      const msg = err instanceof Error ? err.message : String(err);
      stderr.write(`[cra-switch-mcp] stdio transport error: ${msg}\n`);
    } catch {
      // Never propagate secondary stderr write failures
    }
  };

  const processPayload = (rawJson        )       => {
    chain = chain
      .then(async () => {
        try {
          let parsed         ;
          try {
            parsed = JSON.parse(rawJson);
          } catch (err) {
            const parseErr = makeRpcError(
              null,
              -32700,
              `Parse error: ${err instanceof Error ? err.message : String(err)}`,
            );
            output.write(`${JSON.stringify(parseErr)}\n`);
            return;
          }

          const response = await handleMcpRequest(parsed, opts);
          if (response !== null) {
            output.write(`${JSON.stringify(response)}\n`);
          }
        } catch (err) {
          safeWriteError(err);
        }
      })
      .catch((err) => {
        safeWriteError(err);
      });
  };

  const drainBuffer = ()       => {
    while (buffer.length > 0) {
      const leadingWs = buffer.match(/^(?:\r?\n)+/);
      if (leadingWs) {
        buffer = buffer.slice(leadingWs[0].length);
        if (buffer.length === 0) return;
      }

      if (HEADER_LINE_RE.test(buffer)) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const headerBlock = buffer.slice(0, headerEnd);
        const match = headerBlock.match(/(?:^|\r\n)content-length:\s*(\d+)/i);
        if (!match) {
          buffer = buffer.slice(headerEnd + 4);
          continue;
        }
        const expectedBytes = Number.parseInt(match[1] , 10);
        const remaining = buffer.slice(headerEnd + 4);
        const remainingBytes = Buffer.byteLength(remaining, 'utf8');
        if (remainingBytes < expectedBytes) return;

        const payloadBuf = Buffer.from(remaining, 'utf8');
        const messageText = payloadBuf.subarray(0, expectedBytes).toString('utf8');
        buffer = payloadBuf.subarray(expectedBytes).toString('utf8');
        processPayload(messageText);
        continue;
      }

      const nlIdx = buffer.indexOf('\n');
      if (nlIdx === -1) return;
      const line = buffer.slice(0, nlIdx).trim();
      buffer = buffer.slice(nlIdx + 1);
      if (!line) continue;
      processPayload(line);
    }
  };

  const onData = (chunk                 )       => {
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    drainBuffer();
  };

  const onEnd = ()       => {
    const trailing = buffer.trim();
    buffer = '';
    if (trailing && !HEADER_LINE_RE.test(trailing)) {
      processPayload(trailing);
    }
  };

  input.on('data', onData);
  input.on('end', onEnd);

  return {
    close: () => {
      input.off('data', onData);
      input.off('end', onEnd);
    },
  };
}
