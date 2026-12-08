/**
 * EU CRA Article 14 ENISA Single Reporting Platform (SRP) draft dossier generator,
 * schema validator, and graceful fallback builder.
 *
 * IMPORTANT: CRA-Switch NEVER auto-submits notifications to ENISA. Every generated
 * artifact embeds LEGAL_DISCLAIMER and ENISA_SRP_PORTAL_URL for manual vendor review.
 */

import { ENISA_SRP_PORTAL_URL, LEGAL_DISCLAIMER, SCHEMA_VERSIONS } from './types.js';
             
                      
                  
                           
             
               
                
            
                    

                                 
                    
                
                
                
 

                                      
                            
                                       
                      
                       
                            
                                           
                              
                              
                                                    
 

                                                                
                     
                   
                       
                   
                  
                   
                                 
 

                                                
                
                      
                      
                         
                       
                          
                            
                           
                     
                            
                                           
                              
                              
                   
                                                    
                   
                  
 

                                                 
                                             
                                   
                                           
                                             
                          
 

                                        
                 
                   
 

const VALID_STAGES = new Set            ([
  'early_warning_24h',
  'detailed_notification_72h',
  'final_report_14d',
]);

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export function escapeXml(value        )         {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function normalizeRepoInput(repo                         )   
                   
                
                   
  {
  if (typeof repo === 'string') {
    const parts = repo.split('/').filter((s) => s.length > 0);
    return {
      forge: 'github',
      owner: parts[0] ?? '',
      repoName: parts.slice(1).join('/'),
    };
  }
  return {
    forge: repo.forge ?? 'github',
    owner: (repo.owner ?? '').trim(),
    repoName: (repo.repo ?? repo.name ?? '').trim(),
  };
}

function normalizeReleaseInput(
  release                            ,
  owner        ,
  repoName        ,
)   
                     
                  
                      
                  
                 
                                 
  {
  const nowIso = new Date().toISOString();
  if (typeof release === 'string') {
    const tag = release.trim();
    const base = 'https://craswitch.dev';
    return {
      releaseTag: tag,
      awareAt: nowIso,
      generatedAt: nowIso,
      sbomRef: `${base}/api/v1/sbom/${owner}/${repoName}/${encodeURIComponent(tag)}`,
      vexRef: `${base}/.well-known/vex.json?repo=${owner}/${repoName}`,
    };
  }

  const base = (release.baseUrl ?? 'https://craswitch.dev').replace(/\/+$/, '');
  const tag = (release.releaseTag ?? '').trim();
  const awareAt = release.awareAt ?? nowIso;
  const generatedAt = release.generatedAt ?? nowIso;
  return {
    releaseTag: tag,
    awareAt,
    generatedAt,
    sbomRef:
      release.sbomRef ?? `${base}/api/v1/sbom/${owner}/${repoName}/${encodeURIComponent(tag)}`,
    vexRef: release.vexRef ?? `${base}/.well-known/vex.json?repo=${owner}/${repoName}`,
    remediationResolvedAt: release.remediationResolvedAt,
  };
}

function stageHeading(stage            )         {
  switch (stage) {
    case 'early_warning_24h':
      return 'Stage 1: Early Warning Notification (Article 14(2)(a) — within 24 hours)';
    case 'detailed_notification_72h':
      return 'Stage 2: Vulnerability Notification (Article 14(2)(b) — within 72 hours)';
    case 'final_report_14d':
      return 'Stage 3: Final Report (Article 14(2)(c) — within 14 days of corrective measure)';
  }
}

function sanitizeXmlComment(text        )         {
  // XML 1.0 forbids `--` anywhere inside comments and trailing `-` before `-->`
  return escapeXml(text).replace(/-{2,}/g, (run) => run.split('').join(' ')).replace(/-+$/g, '');
}

function buildXmlDraft(dossier                                                         , fallbackNotes           )         {
  const fallbackComment =
    dossier.fallbackMode && fallbackNotes && fallbackNotes.length > 0
      ? `  <!-- FALLBACK MODE ACTIVE: ${sanitizeXmlComment(fallbackNotes.join('; '))} -->\n`
      : '';

  const sourcesXml = dossier.vulnerability.sources
    .map((s) => `      <Source>${escapeXml(s)}</Source>`)
    .join('\n');
  const purlsXml = dossier.vulnerability.matchedPurls
    .map((p) => `      <Purl>${escapeXml(p)}</Purl>`)
    .join('\n');
  const refsXml = dossier.vulnerability.references
    .map((r) => `      <Reference>${escapeXml(r)}</Reference>`)
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<EnisaCraSrpDraft schemaVersion="${escapeXml(dossier.schemaVersion)}" stage="${escapeXml(dossier.stage)}" fallbackMode="${dossier.fallbackMode ? 'true' : 'false'}" autoSubmitted="false">`,
    fallbackComment.trimEnd(),
    `  <GeneratedAt>${escapeXml(dossier.generatedAt)}</GeneratedAt>`,
    `  <SubmissionPortal>${escapeXml(dossier.submissionUrl)}</SubmissionPortal>`,
    `  <LegalDisclaimer>${escapeXml(dossier.legalDisclaimer)}</LegalDisclaimer>`,
    '  <Deadlines>',
    `    <AwareAt>${escapeXml(dossier.deadlines.awareAt)}</AwareAt>`,
    `    <EarlyWarningDueAt>${escapeXml(dossier.deadlines.earlyWarningDueAt)}</EarlyWarningDueAt>`,
    `    <DetailedNotificationDueAt>${escapeXml(dossier.deadlines.detailedNotificationDueAt)}</DetailedNotificationDueAt>`,
    ...(dossier.deadlines.finalReportDueAt
      ? [`    <FinalReportDueAt>${escapeXml(dossier.deadlines.finalReportDueAt)}</FinalReportDueAt>`]
      : []),
    '  </Deadlines>',
    '  <Product>',
    `    <Forge>${escapeXml(dossier.product.forge)}</Forge>`,
    `    <Owner>${escapeXml(dossier.product.owner)}</Owner>`,
    `    <Repository>${escapeXml(dossier.product.repo)}</Repository>`,
    `    <ReleaseTag>${escapeXml(dossier.product.releaseTag)}</ReleaseTag>`,
    `    <SbomRef>${escapeXml(dossier.product.sbomRef)}</SbomRef>`,
    `    <VexRef>${escapeXml(dossier.product.vexRef)}</VexRef>`,
    '  </Product>',
    '  <Vulnerability activelyExploited="true">',
    `    <VulnId>${escapeXml(dossier.vulnerability.vulnId)}</VulnId>`,
    ...(dossier.vulnerability.cveId
      ? [`    <CveId>${escapeXml(dossier.vulnerability.cveId)}</CveId>`]
      : []),
    ...(dossier.vulnerability.euvdId
      ? [`    <EuvdId>${escapeXml(dossier.vulnerability.euvdId)}</EuvdId>`]
      : []),
    `    <Summary>${escapeXml(dossier.vulnerability.summary)}</Summary>`,
    '    <Sources>',
    sourcesXml,
    '    </Sources>',
    '    <MatchedComponents>',
    purlsXml,
    '    </MatchedComponents>',
    '    <References>',
    refsXml,
    '    </References>',
    '  </Vulnerability>',
    '</EnisaCraSrpDraft>',
  ]
    .filter((line) => line.length > 0)
    .join('\n');
}

function buildMarkdownChecklist(
  dossier                                                         ,
  fallbackNotes           ,
)         {
  const stageTasks                               = {
    early_warning_24h: [
      '- [ ] Confirm whether the matched production component is reachable in your shipped artifact.',
      '- [ ] Identify EU Member States where the affected product version has been made available.',
      '- [ ] If NOT exploitable, commit a `.cra-vex.json` `not_affected` justification to suppress the alert and publish signed OpenVEX.',
      `- [ ] If exploitable, log into the ENISA Single Reporting Platform (${ENISA_SRP_PORTAL_URL}) and manually submit the 24h Early Warning before \`${dossier.deadlines.earlyWarningDueAt}\`.`,
    ],
    detailed_notification_72h: [
      '- [ ] Document vulnerability severity, exploit vector, and initial impact assessment.',
      '- [ ] Attach CycloneDX 1.6 SBOM and signed OpenVEX document (`/.well-known/vex.json`).',
      '- [ ] Describe temporary mitigations or corrective patches under development.',
      `- [ ] Manually submit the 72h Detailed Vulnerability Notification at ${ENISA_SRP_PORTAL_URL} before \`${dossier.deadlines.detailedNotificationDueAt}\`.`,
    ],
    final_report_14d: [
      '- [ ] Confirm patch/remediation release tag and customer notification date.',
      '- [ ] Document root cause, severity assessment, and any available indicators of compromise (IoCs).',
      '- [ ] Update `.cra-vex.json` / release SBOM to reflect `fixed` status.',
      `- [ ] Manually submit the 14-day Final Report at ${ENISA_SRP_PORTAL_URL} before \`${dossier.deadlines.finalReportDueAt ?? '14 days post-remediation'}\`.`,
    ],
  };

  const lines           = [
    `# EU CRA Article 14 Draft Dossier — ${dossier.vulnerability.vulnId}`,
    '',
    `> **${stageHeading(dossier.stage)}**`,
    '> **MANUAL SUBMISSION REQUIRED — NEVER AUTO-FILED BY CRA-SWITCH**',
    '',
    `> ${dossier.legalDisclaimer}`,
    '',
  ];

  if (dossier.fallbackMode) {
    lines.push(
      '## Schema Fallback Notice',
      '',
      'Primary ENISA SRP schema validation detected incomplete metadata; this dossier was rendered in **safe fallback mode** so your 24h notification clock is never blocked.',
      ...(fallbackNotes && fallbackNotes.length > 0
        ? ['', ...fallbackNotes.map((n) => `- ${n}`)]
        : []),
      '',
    );
  }

  lines.push(
    '## Statutory Deadlines (EU Cyber Resilience Act Art. 14)',
    '',
    `- **Awareness Timestamp:** \`${dossier.deadlines.awareAt}\``,
    `- **24h Early Warning Due:** \`${dossier.deadlines.earlyWarningDueAt}\``,
    `- **72h Detailed Notification Due:** \`${dossier.deadlines.detailedNotificationDueAt}\``,
    ...(dossier.deadlines.finalReportDueAt
      ? [`- **14d Final Report Due:** \`${dossier.deadlines.finalReportDueAt}\``]
      : []),
    `- **Official ENISA SRP Portal:** ${dossier.submissionUrl}`,
    '',
    '## Affected Product',
    '',
    `- **Repository:** \`${dossier.product.owner}/${dossier.product.repo}\` (${dossier.product.forge})`,
    `- **Release Tag:** \`${dossier.product.releaseTag}\``,
    `- **CycloneDX 1.6 SBOM:** ${dossier.product.sbomRef}`,
    `- **Signed OpenVEX:** ${dossier.product.vexRef}`,
    '',
    '## Actively Exploited Vulnerability',
    '',
    `- **Primary ID:** \`${dossier.vulnerability.vulnId}\``,
    ...(dossier.vulnerability.cveId ? [`- **CVE:** \`${dossier.vulnerability.cveId}\``] : []),
    ...(dossier.vulnerability.euvdId ? [`- **ENISA EUVD:** \`${dossier.vulnerability.euvdId}\``] : []),
    `- **Intel Sources:** ${dossier.vulnerability.sources.join(', ')}`,
    `- **Summary:** ${dossier.vulnerability.summary}`,
    '',
    '### Matched Production PURLs',
    '',
    ...dossier.vulnerability.matchedPurls.map((p) => `- \`${p}\``),
    '',
    '## Operator Action Checklist',
    '',
    ...stageTasks[dossier.stage],
    '',
  );

  if (dossier.vulnerability.references.length > 0) {
    lines.push(
      '## References',
      '',
      ...dossier.vulnerability.references.map((r) => `- ${r}`),
      '',
    );
  }

  return lines.join('\n');
}

function stageReportTypeLabel(stage            )         {
  switch (stage) {
    case 'early_warning_24h':
      return 'Early Warning (Article 14(2)(a) — 24h)';
    case 'detailed_notification_72h':
      return 'Vulnerability Notification (Article 14(2)(b) — 72h)';
    case 'final_report_14d':
      return 'Final Report (Article 14(2)(c) — 14d)';
  }
}

function buildWebFormWorksheet(
  core                                                         ,
  opts                      ,
)                           {
  const states =
    opts?.euMemberStatesDistributed && opts.euMemberStatesDistributed.length > 0
      ? Array.from(new Set(opts.euMemberStatesDistributed.map((s) => s.trim().toUpperCase()).filter(Boolean)))
      : ['EU (Confirm specific Member States before submission)'];
  const confirmedAt = opts?.confirmedAt ?? core.deadlines.awareAt;
  const confirmedMs = Date.parse(confirmedAt);
  const detectedAt = opts?.detectedAt ?? confirmedAt;
  const crossBorderImpact =
    opts?.crossBorderImpact ?? (states.length > 1 || states[0]?.startsWith('EU') === true);

  return {
    reportType: stageReportTypeLabel(core.stage),
    coordinatorCsirt: opts?.coordinatorCsirt?.trim() || 'DESIGNATED-NATIONAL-CSIRT (confirm in SRP)',
    euMemberStatesDistributed: states,
    productIdentifier: `${core.product.owner}/${core.product.repo}`,
    releaseVersion: core.product.releaseTag,
    affectedPurls: [...core.vulnerability.matchedPurls],
    detectedAt,
    confirmedAt,
    suspectedMaliciousExploitation: opts?.suspectedMaliciousExploitation ?? true,
    crossBorderImpact,
    sensitivityFlags:
      opts?.sensitivityFlags && opts.sensitivityFlags.length > 0
        ? [...opts.sensitivityFlags]
        : ['TLP:AMBER', 'CRA-ART14-CONFIDENTIAL'],
    mitigationStatus:
      opts?.mitigationStatus?.trim() ||
      'Under active remediation — verify patch availability or publish signed OpenVEX mitigation.',
    statutoryDeadlines: {
      earlyWarning24h: core.deadlines.earlyWarningDueAt,
      detailedNotification72h: core.deadlines.detailedNotificationDueAt,
      finalReport14d:
        core.deadlines.finalReportDueAt ??
        (Number.isNaN(confirmedMs) ? '' : new Date(confirmedMs + 14 * DAY_MS).toISOString()),
    },
  };
}

function buildWebFormWorksheetMarkdown(
  worksheet                          ,
  vulnId        ,
)         {
  return [
    `# ENISA SRP 1:1 Manual Web-Form Copy-Paste Worksheet — ${vulnId}`,
    '',
    `> **Portal URL (EU Login + MFA required):** ${ENISA_SRP_PORTAL_URL}`,
    '> **CRA-Switch NEVER auto-submits notifications to ENISA.** Copy each verified field below into the official SRP form.',
    '',
    '| ENISA SRP Web-Form Field | Value to Paste |',
    '|---|---|',
    `| **Report Type** | ${worksheet.reportType} |`,
    `| **Coordinator CSIRT** | \`${worksheet.coordinatorCsirt}\` |`,
    `| **EU Member States Distributed** | ${worksheet.euMemberStatesDistributed.join(', ')} |`,
    `| **Product Identifier** | \`${worksheet.productIdentifier}\` |`,
    `| **Release / Version** | \`${worksheet.releaseVersion}\` |`,
    `| **Vulnerability ID** | \`${vulnId}\` |`,
    `| **Detected At (Internal Triage)** | \`${worksheet.detectedAt}\` |`,
    `| **Confirmed At (Statutory Clock Start)** | \`${worksheet.confirmedAt}\` |`,
    `| **Suspected Unlawful / Malicious Exploitation** | ${worksheet.suspectedMaliciousExploitation ? 'Yes' : 'No'} |`,
    `| **Cross-Border EU Impact** | ${worksheet.crossBorderImpact ? 'Yes' : 'No'} |`,
    `| **Sensitivity / Handling Flags** | ${worksheet.sensitivityFlags.join(', ')} |`,
    `| **Mitigation / Patch Status** | ${worksheet.mitigationStatus} |`,
    `| **24h Early Warning Deadline** | \`${worksheet.statutoryDeadlines.earlyWarning24h}\` |`,
    `| **72h Detailed Notification Deadline** | \`${worksheet.statutoryDeadlines.detailedNotification72h}\` |`,
    `| **14d Final Report Deadline** | \`${worksheet.statutoryDeadlines.finalReport14d}\` |`,
    '',
    '## Affected Production PURLs',
    '',
    ...worksheet.affectedPurls.map((p) => `- \`${p}\``),
    '',
    `> ${LEGAL_DISCLAIMER}`,
  ].join('\n');
}

function buildArticle14_8Advisory(
  worksheet                          ,
  vuln                                                                           ,
  product                                     ,
  severity                                         = 'high',
)                      {
  const idLabel = vuln.cveId ?? vuln.vulnId;
  const purlBullets = worksheet.affectedPurls.map((p) => `- \`${p}\``).join('\n');
  const refBullets = vuln.references.map((r) => `- ${r}`).join('\n');

  const markdown = [
    `# Security Advisory (EU CRA Article 14(8)) — ${worksheet.productIdentifier} (${worksheet.releaseVersion})`,
    '',
    `**Vulnerability:** \`${idLabel}\`  `,
    `**Severity:** \`${severity.toUpperCase()}\`  `,
    `**Confirmed Exploitation Status:** Confirmed under EU CRA Article 14 triage (\`${worksheet.confirmedAt}\`)  `,
    `**Mitigation Status:** ${worksheet.mitigationStatus}`,
    '',
    '## Summary',
    '',
    vuln.summary,
    '',
    '## Affected Product & Components',
    '',
    `- **Product:** \`${worksheet.productIdentifier}\` version \`${worksheet.releaseVersion}\``,
    `- **Affected EU Member States:** ${worksheet.euMemberStatesDistributed.join(', ')}`,
    `- **Signed OpenVEX Feed:** ${product.vexRef}`,
    `- **CycloneDX 1.6 SBOM:** ${product.sbomRef}`,
    '',
    '### Affected Production PURLs',
    '',
    purlBullets || '- (See attached SBOM)',
    '',
    '## Recommended Customer Actions',
    '',
    '1. Upgrade immediately once the patched release is published or apply the documented mitigating controls.',
    `2. Verify machine-readable exploitability status via our Ed25519-signed OpenVEX feed: ${product.vexRef}`,
    '3. Contact our security team if you require additional EU CRA Article 14(8) remediation guidance.',
    ...(refBullets ? ['', '## References', '', refBullets] : []),
    '',
    `> ${LEGAL_DISCLAIMER}`,
  ].join('\n');

  const emailSubject = `[Security Advisory / EU CRA Art. 14(8)] ${worksheet.productIdentifier} ${worksheet.releaseVersion} — ${idLabel}`;
  const emailBody = [
    `Hello,`,
    '',
    `Pursuant to EU Cyber Resilience Act Article 14(8), we are notifying impacted users of an actively exploited vulnerability (${idLabel}) confirmed in ${worksheet.productIdentifier} ${worksheet.releaseVersion}.`,
    '',
    `Summary: ${vuln.summary}`,
    `Mitigation Status: ${worksheet.mitigationStatus}`,
    `Confirmed At: ${worksheet.confirmedAt}`,
    '',
    'Affected Components:',
    ...worksheet.affectedPurls.map((p) => `  - ${p}`),
    '',
    `Machine-Readable Signed OpenVEX: ${product.vexRef}`,
    `CycloneDX 1.6 SBOM: ${product.sbomRef}`,
    '',
    'Please review the recommended mitigation steps and upgrade as soon as the fixed release is available.',
    '',
    LEGAL_DISCLAIMER,
  ].join('\n');

  const ghsaPayload                                     = {
    summary: `${worksheet.productIdentifier} ${worksheet.releaseVersion}: Actively exploited vulnerability (${idLabel})`,
    description: markdown,
    severity,
    ...(vuln.cveId ? { cve_id: vuln.cveId } : {}),
  };

  return {
    markdown,
    emailSubject,
    emailBody,
    ghsaPayload,
  };
}

function assembleDossier(
  core                                                         ,
  fallbackNotes           ,
  opts                      ,
)                  {
  const webFormWorksheet = buildWebFormWorksheet(core, opts);
  const webFormWorksheetMarkdown = buildWebFormWorksheetMarkdown(
    webFormWorksheet,
    core.vulnerability.vulnId,
  );
  const article14_8Advisory = buildArticle14_8Advisory(
    webFormWorksheet,
    core.vulnerability,
    core.product,
    opts?.severity ?? 'high',
  );
  return {
    ...core,
    xmlDraft: buildXmlDraft(core, fallbackNotes),
    markdownChecklist: buildMarkdownChecklist(core, fallbackNotes),
    webFormWorksheet,
    webFormWorksheetMarkdown,
    article14_8Advisory,
  };
}

function isValidIsoTimestamp(val         )          {
  return typeof val === 'string' && val.trim().length > 0 && !Number.isNaN(Date.parse(val));
}

/**
 * Validates an ENISA SRP Article 14 draft dossier against CRA-Switch schema requirements.
 */
export function validateEnisaDossier(dossier         )                        {
  const errors           = [];
  if (!dossier || typeof dossier !== 'object') {
    return { valid: false, errors: ['Dossier must be an object'] };
  }
  const d = dossier                           ;

  if (typeof d.schemaVersion !== 'string' || d.schemaVersion.trim().length === 0) {
    errors.push('schemaVersion is required');
  }
  if (typeof d.stage !== 'string' || !VALID_STAGES.has(d.stage              )) {
    errors.push(`Invalid stage: ${String(d.stage)}`);
  }
  if (!isValidIsoTimestamp(d.generatedAt)) {
    errors.push('generatedAt must be a valid ISO-8601 timestamp');
  }

  const deadlines = d.deadlines                                       ;
  if (!deadlines || typeof deadlines !== 'object') {
    errors.push('deadlines object is required');
  } else {
    if (!isValidIsoTimestamp(deadlines.awareAt)) errors.push('deadlines.awareAt must be valid ISO-8601');
    if (!isValidIsoTimestamp(deadlines.earlyWarningDueAt)) {
      errors.push('deadlines.earlyWarningDueAt must be valid ISO-8601');
    }
    if (!isValidIsoTimestamp(deadlines.detailedNotificationDueAt)) {
      errors.push('deadlines.detailedNotificationDueAt must be valid ISO-8601');
    }
  }

  const product = d.product                                       ;
  if (!product || typeof product !== 'object') {
    errors.push('product object is required');
  } else {
    if (typeof product.owner !== 'string' || product.owner.trim().length === 0) {
      errors.push('product.owner is required');
    }
    if (typeof product.repo !== 'string' || product.repo.trim().length === 0) {
      errors.push('product.repo is required');
    }
    if (typeof product.releaseTag !== 'string' || product.releaseTag.trim().length === 0) {
      errors.push('product.releaseTag is required');
    }
    if (typeof product.sbomRef !== 'string' || product.sbomRef.trim().length === 0) {
      errors.push('product.sbomRef is required');
    }
    if (typeof product.vexRef !== 'string' || product.vexRef.trim().length === 0) {
      errors.push('product.vexRef is required');
    }
  }

  const vuln = d.vulnerability                                       ;
  if (!vuln || typeof vuln !== 'object') {
    errors.push('vulnerability object is required');
  } else {
    if (typeof vuln.vulnId !== 'string' || vuln.vulnId.trim().length === 0) {
      errors.push('vulnerability.vulnId is required');
    }
    if (!Array.isArray(vuln.sources) || vuln.sources.length === 0) {
      errors.push('vulnerability.sources must be a non-empty array');
    }
    if (!Array.isArray(vuln.matchedPurls) || vuln.matchedPurls.length === 0) {
      errors.push('vulnerability.matchedPurls must be a non-empty array');
    }
    if (vuln.activelyExploited !== true) {
      errors.push('vulnerability.activelyExploited must be true');
    }
  }

  if (typeof d.legalDisclaimer !== 'string' || !d.legalDisclaimer.includes('NOT LEGAL ADVICE')) {
    errors.push('legalDisclaimer must include mandatory non-legal-advice notice');
  }
  if (d.submissionUrl !== ENISA_SRP_PORTAL_URL) {
    errors.push(`submissionUrl must equal ${ENISA_SRP_PORTAL_URL}`);
  }
  if (typeof d.markdownChecklist !== 'string' || !d.markdownChecklist.includes(ENISA_SRP_PORTAL_URL)) {
    errors.push('markdownChecklist must be non-empty and reference ENISA_SRP_PORTAL_URL');
  }
  if (
    typeof d.xmlDraft !== 'string' ||
    !d.xmlDraft.includes('<?xml') ||
    !d.xmlDraft.includes('autoSubmitted="false"') ||
    !d.xmlDraft.includes('</EnisaCraSrpDraft>')
  ) {
    errors.push('xmlDraft must be well-formed XML with autoSubmitted="false"');
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Graceful fallback builder guaranteed to produce a schema-valid ENISA SRP draft dossier
 * even when upstream metadata is incomplete or schema checks fail.
 */
function extractDossierOptions(
  release                            ,
  options                      ,
)                      {
  const fromRelease                      = typeof release === 'string' ? {} : release;
  return {
    coordinatorCsirt: options?.coordinatorCsirt ?? fromRelease.coordinatorCsirt,
    euMemberStatesDistributed:
      options?.euMemberStatesDistributed ?? fromRelease.euMemberStatesDistributed,
    detectedAt: options?.detectedAt ?? fromRelease.detectedAt,
    confirmedAt: options?.confirmedAt ?? fromRelease.confirmedAt,
    mitigationStatus: options?.mitigationStatus ?? fromRelease.mitigationStatus,
    suspectedMaliciousExploitation:
      options?.suspectedMaliciousExploitation ?? fromRelease.suspectedMaliciousExploitation,
    crossBorderImpact: options?.crossBorderImpact ?? fromRelease.crossBorderImpact,
    sensitivityFlags: options?.sensitivityFlags ?? fromRelease.sensitivityFlags,
    severity: options?.severity ?? fromRelease.severity,
  };
}

export function buildFallbackEnisaDossier(
  stage            ,
  repo                         ,
  release                            ,
  match                       ,
  validationErrors           = [],
  options                      ,
)                  {
  const safeStage             = VALID_STAGES.has(stage) ? stage : 'early_warning_24h';
  const normRepo = normalizeRepoInput(repo);
  const owner = normRepo.owner || 'unknown-org';
  const repoName = normRepo.repoName || 'unknown-repo';
  const normRel = normalizeReleaseInput(release, owner, repoName);
  const mergedOpts = extractDossierOptions(release, options);

  const nowIso = new Date().toISOString();
  const baseClock = mergedOpts.confirmedAt ?? normRel.awareAt;
  const awareMs = Date.parse(baseClock);
  const safeAwareMs = Number.isNaN(awareMs) ? Date.now() : awareMs;
  const awareAt = new Date(safeAwareMs).toISOString();
  const generatedAt = isValidIsoTimestamp(normRel.generatedAt) ? normRel.generatedAt : nowIso;
  const remMs = normRel.remediationResolvedAt ? Date.parse(normRel.remediationResolvedAt) : NaN;
  const finalBaseMs = Number.isNaN(remMs) ? safeAwareMs : remMs;

  const matchedPurls =
    Array.isArray(match.matchedComponents) && match.matchedComponents.length > 0
      ? match.matchedComponents.map((c) => c.purl).filter((p) => p.length > 0)
      : [`pkg:github/${owner}/${repoName}@${normRel.releaseTag || 'unknown'}`];

  const sources                  =
    Array.isArray(match.sources) && match.sources.length > 0 ? match.sources : ['cisa_kev'];

  const vulnId = (match.vulnId ?? match.cveId ?? match.euvdId ?? 'UNKNOWN-VULN').trim() || 'UNKNOWN-VULN';

  const core                                                          = {
    schemaVersion: SCHEMA_VERSIONS.enisaSrp,
    fallbackMode: true,
    stage: safeStage,
    generatedAt,
    deadlines: {
      awareAt,
      earlyWarningDueAt: new Date(safeAwareMs + 24 * HOUR_MS).toISOString(),
      detailedNotificationDueAt: new Date(safeAwareMs + 72 * HOUR_MS).toISOString(),
      finalReportDueAt: new Date(finalBaseMs + 14 * DAY_MS).toISOString(),
    },
    product: {
      forge: normRepo.forge,
      owner,
      repo: repoName,
      releaseTag: normRel.releaseTag || 'untagged',
      sbomRef: normRel.sbomRef,
      vexRef: normRel.vexRef,
    },
    vulnerability: {
      vulnId,
      ...(match.cveId ? { cveId: match.cveId } : {}),
      ...(match.euvdId ? { euvdId: match.euvdId } : {}),
      sources,
      matchedPurls,
      summary:
        match.summary && match.summary.trim().length > 0
          ? match.summary.trim()
          : 'Actively exploited vulnerability flagged by CRA-Switch fallback builder.',
      references:
        Array.isArray(match.references) && match.references.length > 0
          ? match.references
          : [ENISA_SRP_PORTAL_URL],
      activelyExploited: true,
    },
    legalDisclaimer: LEGAL_DISCLAIMER,
    submissionUrl: ENISA_SRP_PORTAL_URL,
  };

  const safeOpts                      = {
    ...mergedOpts,
    confirmedAt: awareAt,
    ...(mergedOpts.detectedAt && Number.isNaN(Date.parse(mergedOpts.detectedAt))
      ? { detectedAt: awareAt }
      : {}),
  };

  return assembleDossier(core, validationErrors, safeOpts);
}

/**
 * Generates an EU CRA Article 14 ENISA SRP draft dossier (JSON + XML + Markdown checklist
 * + 1:1 ENISA SRP Web-Form Worksheet + parallel Article 14(8) Customer Advisory).
 * Automatically runs `validateEnisaDossier` and invokes `buildFallbackEnisaDossier` if
 * any schema check fails so an operator's 24h window is never blocked.
 */
export function generateEnisaDossier(
  stage            ,
  repo                         ,
  release                            ,
  match              ,
  options                      ,
)                  {
  const normRepo = normalizeRepoInput(repo);
  const normRel = normalizeReleaseInput(release, normRepo.owner, normRepo.repoName);
  const mergedOpts = extractDossierOptions(release, options);

  const effectiveAwareAt = mergedOpts.confirmedAt ?? normRel.awareAt;
  const awareMs = Date.parse(effectiveAwareAt);
  const remMs = normRel.remediationResolvedAt ? Date.parse(normRel.remediationResolvedAt) : NaN;
  const finalBaseMs = Number.isNaN(remMs) ? awareMs : remMs;

  const core                                                          = {
    schemaVersion: SCHEMA_VERSIONS.enisaSrp,
    fallbackMode: false,
    stage,
    generatedAt: normRel.generatedAt,
    deadlines: {
      awareAt: effectiveAwareAt,
      earlyWarningDueAt: Number.isNaN(awareMs)
        ? ''
        : new Date(awareMs + 24 * HOUR_MS).toISOString(),
      detailedNotificationDueAt: Number.isNaN(awareMs)
        ? ''
        : new Date(awareMs + 72 * HOUR_MS).toISOString(),
      finalReportDueAt: Number.isNaN(finalBaseMs)
        ? undefined
        : new Date(finalBaseMs + 14 * DAY_MS).toISOString(),
    },
    product: {
      forge: normRepo.forge,
      owner: normRepo.owner,
      repo: normRepo.repoName,
      releaseTag: normRel.releaseTag,
      sbomRef: normRel.sbomRef,
      vexRef: normRel.vexRef,
    },
    vulnerability: {
      vulnId: match.vulnId,
      ...(match.cveId ? { cveId: match.cveId } : {}),
      ...(match.euvdId ? { euvdId: match.euvdId } : {}),
      sources: match.sources,
      matchedPurls: match.matchedComponents.map((c) => c.purl),
      summary: match.summary,
      references: match.references,
      activelyExploited: true,
    },
    legalDisclaimer: LEGAL_DISCLAIMER,
    submissionUrl: ENISA_SRP_PORTAL_URL,
  };

  const dossier = assembleDossier(core, undefined, mergedOpts);
  const check = validateEnisaDossier(dossier);
  if (!check.valid) {
    return buildFallbackEnisaDossier(stage, repo, release, match, check.errors, mergedOpts);
  }
  return dossier;
}

/**
 * Standalone 1:1 ENISA SRP Web-Form Worksheet + Article 14(8) Customer Advisory generator
 * for `/tools/enisa-srp-builder` and MCP `craswitch_draft_enisa_srp`.
 */
export function generateEnisaWorksheetStandalone(
  input                               ,
)                                 {
  const cveId = input.cveId.trim().toUpperCase();
  const stage             =
    input.stage && VALID_STAGES.has(input.stage) ? input.stage : 'early_warning_24h';
  const confirmedMs = Date.parse(input.confirmedAt);
  const safeConfirmedMs = Number.isNaN(confirmedMs) ? Date.now() : confirmedMs;
  const confirmedAt = new Date(safeConfirmedMs).toISOString();
  const detectedAt =
    input.detectedAt && !Number.isNaN(Date.parse(input.detectedAt))
      ? new Date(Date.parse(input.detectedAt)).toISOString()
      : confirmedAt;

  const productRaw = (input.productName ?? 'vendor/product').trim() || 'vendor/product';
  const [owner, repo] = productRaw.includes('/')
    ? [productRaw.slice(0, productRaw.indexOf('/')), productRaw.slice(productRaw.indexOf('/') + 1)]
    : ['vendor', productRaw];
  const releaseVersion = (input.releaseVersion ?? 'v1.0.0').trim() || 'v1.0.0';

  const affectedPurls =
    input.affectedPurls && input.affectedPurls.length > 0
      ? input.affectedPurls.map((p) => p.trim()).filter(Boolean)
      : [`pkg:github/${owner}/${repo}@${releaseVersion}`];

  const base = 'https://craswitch.dev';
  const sbomRef =
    input.sbomRef ?? `${base}/api/v1/sbom/${owner}/${repo}/${encodeURIComponent(releaseVersion)}`;
  const vexRef = input.vexRef ?? `${base}/.well-known/vex.json?repo=${owner}/${repo}`;

  const core                                                          = {
    schemaVersion: SCHEMA_VERSIONS.enisaSrp,
    fallbackMode: false,
    stage,
    generatedAt: new Date().toISOString(),
    deadlines: {
      awareAt: confirmedAt,
      earlyWarningDueAt: new Date(safeConfirmedMs + 24 * HOUR_MS).toISOString(),
      detailedNotificationDueAt: new Date(safeConfirmedMs + 72 * HOUR_MS).toISOString(),
      finalReportDueAt: new Date(safeConfirmedMs + 14 * DAY_MS).toISOString(),
    },
    product: {
      forge: 'github',
      owner,
      repo,
      releaseTag: releaseVersion,
      sbomRef,
      vexRef,
    },
    vulnerability: {
      vulnId: cveId,
      ...(cveId.startsWith('CVE-') ? { cveId } : {}),
      sources: ['cisa_kev'],
      matchedPurls: affectedPurls,
      summary:
        input.summary?.trim() ||
        `Confirmed actively exploited vulnerability ${cveId} affecting ${owner}/${repo} ${releaseVersion}.`,
      references: cveId.startsWith('CVE-')
        ? [`https://nvd.nist.gov/vuln/detail/${cveId}`, ENISA_SRP_PORTAL_URL]
        : [ENISA_SRP_PORTAL_URL],
      activelyExploited: true,
    },
    legalDisclaimer: LEGAL_DISCLAIMER,
    submissionUrl: ENISA_SRP_PORTAL_URL,
  };

  const opts                      = {
    coordinatorCsirt: input.coordinatorCsirt,
    euMemberStatesDistributed: input.memberStates,
    detectedAt,
    confirmedAt,
    mitigationStatus: input.mitigationStatus,
    suspectedMaliciousExploitation: input.suspectedMaliciousExploitation,
    crossBorderImpact: input.crossBorderImpact,
    sensitivityFlags: input.sensitivityFlags,
    severity: input.severity,
  };

  const webFormWorksheet = buildWebFormWorksheet(core, opts);
  const webFormWorksheetMarkdown = buildWebFormWorksheetMarkdown(webFormWorksheet, cveId);
  const article14_8Advisory = buildArticle14_8Advisory(
    webFormWorksheet,
    core.vulnerability,
    core.product,
    opts.severity ?? 'high',
  );

  return {
    webFormWorksheet,
    webFormWorksheetMarkdown,
    article14_8Advisory,
    submissionUrl: ENISA_SRP_PORTAL_URL,
    legalDisclaimer: LEGAL_DISCLAIMER,
  };
}

/**
 * Formats an ENISA SRP dossier as pretty-printed JSON (without redundant inline xml/md bloat
 * when callers want pure JSON, or full object preserved).
 */
export function formatEnisaDossierJson(dossier                 )         {
  return JSON.stringify(dossier, null, 2);
}
