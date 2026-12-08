/**
 * EU CRA Article 14 Specifier Core (`art14.ts`).
 *
 * Powers the paywall-safe Remote Streamable HTTP MCP specifier tools:
 * - `calculateArt14Deadlines` — exact UTC 24h / 72h / 14d (+1 calendar month for severe incidents)
 * - `mapNationalCsirtCdac` — complete 27 EU Member States CDaC CSIRT + non-EU manufacturer waterfall
 * - `triageCveCraArt14` — CVE/EUVD/GHSA correlation & 4-state Art. 14 applicability triage
 *
 * Zero external runtime dependencies. Pure strict TypeScript compatible with
 * Node 22 `--experimental-strip-types` and Cloudflare Workers.
 */

import { ENISA_SRP_PORTAL_URL } from './types.js';
             
                      
                    
                  
                
                    

export const MCP_LEGAL_DISCLAIMER =
  'Provided by The Peripety Company, LLC (a Maine limited liability company). CRA-Switch is workflow & triage tooling only — not legal counsel or regulatory certification. CRA-Switch NEVER automatically submits to ENISA SRP (https://portal.cra-srp.enisa.europa.eu); manual vendor filing via EU Login + Assigned Representative is mandatory.'         ;

                                
              
                        
                      
              
 

export const MCP_NEXT_ACTION                = {
  url: 'https://craswitch.dev/#pricing?ref=mcp',
  srpBuilderUrl: 'https://craswitch.dev/tools/enisa-srp-builder?ref=mcp',
  mcpEndpoint: 'https://mcp.craswitch.dev/mcp',
  cta: 'Start live 24h/72h SLA countdown, draft ENISA SRP JSON/PDF packet & lock audit trail in cra-switch',
};

                                   
                          
                  
                    
                    
                    
                         
 

                               
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
         

export const EU_CSIRT_CDAC_MAP                                              = {
  AT: {
    code: 'AT',
    country: 'Austria',
    csirtName: 'CERT.at',
    authority: 'CERT.at / Austrian Federal Chancellery (BKA)',
    portalUrl: 'https://www.cert.at',
    srpRoutingNote: 'Submit via ENISA SRP selecting Austria (CERT.at) as Coordinator CSIRT; simultaneous ENISA copy is routed by SRP.',
  },
  BE: {
    code: 'BE',
    country: 'Belgium',
    csirtName: 'CERT.be',
    authority: 'Centre for Cybersecurity Belgium (CCB)',
    portalUrl: 'https://ccb.belgium.be',
    srpRoutingNote: 'Submit via ENISA SRP selecting Belgium (CERT.be / CCB) as Coordinator CSIRT.',
  },
  BG: {
    code: 'BG',
    country: 'Bulgaria',
    csirtName: 'CERT Bulgaria',
    authority: 'Ministry of e-Governance — National CSIRT Bulgaria',
    portalUrl: 'https://govcert.bg',
    srpRoutingNote: 'Submit via ENISA SRP selecting Bulgaria (CERT Bulgaria) as Coordinator CSIRT.',
  },
  HR: {
    code: 'HR',
    country: 'Croatia',
    csirtName: 'CERT.hr',
    authority: 'CARNET — National CERT of the Republic of Croatia',
    portalUrl: 'https://www.cert.hr',
    srpRoutingNote: 'Submit via ENISA SRP selecting Croatia (CERT.hr) as Coordinator CSIRT.',
  },
  CY: {
    code: 'CY',
    country: 'Cyprus',
    csirtName: 'CSIRT-CY',
    authority: 'Digital Security Authority (DSA) Cyprus',
    portalUrl: 'https://csirt.cy',
    srpRoutingNote: 'Submit via ENISA SRP selecting Cyprus (CSIRT-CY) as Coordinator CSIRT.',
  },
  CZ: {
    code: 'CZ',
    country: 'Czechia',
    csirtName: 'GovCERT.CZ / CSIRT.CZ',
    authority: 'NÚKIB — National Cyber and Information Security Agency',
    portalUrl: 'https://nukib.gov.cz',
    srpRoutingNote: 'Submit via ENISA SRP selecting Czechia (NÚKIB / GovCERT.CZ) as Coordinator CSIRT.',
  },
  DK: {
    code: 'DK',
    country: 'Denmark',
    csirtName: 'CFCS / DKCERT',
    authority: 'Centre for Cyber Security (CFCS) / Ministry of Resilience and Preparedness',
    portalUrl: 'https://www.cfcs.dk',
    srpRoutingNote: 'Submit via ENISA SRP selecting Denmark (CFCS / DKCERT) as Coordinator CSIRT.',
  },
  EE: {
    code: 'EE',
    country: 'Estonia',
    csirtName: 'CERT-EE',
    authority: 'Estonian Information System Authority (RIA)',
    portalUrl: 'https://www.ria.ee',
    srpRoutingNote: 'Submit via ENISA SRP selecting Estonia (CERT-EE / RIA) as Coordinator CSIRT.',
  },
  FI: {
    code: 'FI',
    country: 'Finland',
    csirtName: 'NCSC-FI',
    authority: 'Finnish Transport and Communications Agency (Traficom)',
    portalUrl: 'https://www.kyberturvallisuuskeskus.fi',
    srpRoutingNote: 'Submit via ENISA SRP selecting Finland (NCSC-FI / Traficom) as Coordinator CSIRT.',
  },
  FR: {
    code: 'FR',
    country: 'France',
    csirtName: 'CERT-FR',
    authority: "ANSSI — Agence nationale de la sécurité des systèmes d'information",
    portalUrl: 'https://www.cert.ssi.gouv.fr',
    srpRoutingNote: 'Submit via ENISA SRP selecting France (CERT-FR / ANSSI) as Coordinator CSIRT.',
  },
  DE: {
    code: 'DE',
    country: 'Germany',
    csirtName: 'CERT-Bund',
    authority: 'BSI — Bundesamt für Sicherheit in der Informationstechnik',
    portalUrl: 'https://www.bsi.bund.de',
    srpRoutingNote: 'Submit via ENISA SRP selecting Germany (CERT-Bund / BSI) as Coordinator CSIRT.',
  },
  GR: {
    code: 'GR',
    country: 'Greece',
    csirtName: 'GR-CSIRT',
    authority: 'National Cybersecurity Authority (NCSA) Greece',
    portalUrl: 'https://www.ncsa.gov.gr',
    srpRoutingNote: 'Submit via ENISA SRP selecting Greece (GR-CSIRT / NCSA) as Coordinator CSIRT.',
  },
  HU: {
    code: 'HU',
    country: 'Hungary',
    csirtName: 'NKI / GovCERT-Hungary',
    authority: 'National Cyber Security Institute (SZTFH / NKI)',
    portalUrl: 'https://nki.gov.hu',
    srpRoutingNote: 'Submit via ENISA SRP selecting Hungary (NKI / GovCERT-Hungary) as Coordinator CSIRT.',
  },
  IE: {
    code: 'IE',
    country: 'Ireland',
    csirtName: 'CSIRT-IE',
    authority: 'National Cyber Security Centre (NCSC Ireland)',
    portalUrl: 'https://www.ncsc.gov.ie',
    srpRoutingNote: 'Submit via ENISA SRP selecting Ireland (CSIRT-IE / NCSC) as Coordinator CSIRT.',
  },
  IT: {
    code: 'IT',
    country: 'Italy',
    csirtName: 'CSIRT Italia',
    authority: 'ACN — Agenzia per la Cybersicurezza Nazionale',
    portalUrl: 'https://www.csirt.gov.it',
    srpRoutingNote: 'Submit via ENISA SRP selecting Italy (CSIRT Italia / ACN) as Coordinator CSIRT.',
  },
  LV: {
    code: 'LV',
    country: 'Latvia',
    csirtName: 'CERT.LV',
    authority: 'CERT.LV — Information Technology Security Incident Response Institution',
    portalUrl: 'https://cert.lv',
    srpRoutingNote: 'Submit via ENISA SRP selecting Latvia (CERT.LV) as Coordinator CSIRT.',
  },
  LT: {
    code: 'LT',
    country: 'Lithuania',
    csirtName: 'CERT-LT',
    authority: 'NKSC — National Cyber Security Centre (Lithuania)',
    portalUrl: 'https://www.nksc.lt',
    srpRoutingNote: 'Submit via ENISA SRP selecting Lithuania (CERT-LT / NKSC) as Coordinator CSIRT.',
  },
  LU: {
    code: 'LU',
    country: 'Luxembourg',
    csirtName: 'CIRCL / GOVCERT.LU',
    authority: 'Computer Incident Response Center Luxembourg (CIRCL / HCPN)',
    portalUrl: 'https://www.circl.lu',
    srpRoutingNote: 'Submit via ENISA SRP selecting Luxembourg (CIRCL / GOVCERT.LU) as Coordinator CSIRT.',
  },
  MT: {
    code: 'MT',
    country: 'Malta',
    csirtName: 'CSIRTMalta',
    authority: 'Critical Infrastructure Protection Directorate (CIPD Malta)',
    portalUrl: 'https://csirtmalta.org',
    srpRoutingNote: 'Submit via ENISA SRP selecting Malta (CSIRTMalta) as Coordinator CSIRT.',
  },
  NL: {
    code: 'NL',
    country: 'Netherlands',
    csirtName: 'NCSC-NL',
    authority: 'Nationaal Cyber Security Centrum (NCSC Netherlands)',
    portalUrl: 'https://www.ncsc.nl',
    srpRoutingNote: 'Submit via ENISA SRP selecting Netherlands (NCSC-NL) as Coordinator CSIRT.',
  },
  PL: {
    code: 'PL',
    country: 'Poland',
    csirtName: 'CERT Polska',
    authority: 'NASK — National Research Institute (CSIRT NASK)',
    portalUrl: 'https://cert.pl',
    srpRoutingNote: 'Submit via ENISA SRP selecting Poland (CERT Polska / CSIRT NASK) as Coordinator CSIRT.',
  },
  PT: {
    code: 'PT',
    country: 'Portugal',
    csirtName: 'CERT.PT',
    authority: 'CNCS — Centro Nacional de Cibersegurança',
    portalUrl: 'https://www.cncs.gov.pt',
    srpRoutingNote: 'Submit via ENISA SRP selecting Portugal (CERT.PT / CNCS) as Coordinator CSIRT.',
  },
  RO: {
    code: 'RO',
    country: 'Romania',
    csirtName: 'DNSC / CERT-RO',
    authority: 'National Cyber Security Directorate (DNSC Romania)',
    portalUrl: 'https://dnsc.ro',
    srpRoutingNote: 'Submit via ENISA SRP selecting Romania (DNSC) as Coordinator CSIRT.',
  },
  SK: {
    code: 'SK',
    country: 'Slovakia',
    csirtName: 'SK-CERT',
    authority: 'NBÚ — National Security Authority of the Slovak Republic',
    portalUrl: 'https://www.sk-cert.sk',
    srpRoutingNote: 'Submit via ENISA SRP selecting Slovakia (SK-CERT / NBÚ) as Coordinator CSIRT.',
  },
  SI: {
    code: 'SI',
    country: 'Slovenia',
    csirtName: 'SI-CERT',
    authority: 'SI-CERT / Government Information Security Office (URSIV)',
    portalUrl: 'https://www.cert.si',
    srpRoutingNote: 'Submit via ENISA SRP selecting Slovenia (SI-CERT) as Coordinator CSIRT.',
  },
  ES: {
    code: 'ES',
    country: 'Spain',
    csirtName: 'INCIBE-CERT / CCN-CERT',
    authority: 'INCIBE — Instituto Nacional de Ciberseguridad',
    portalUrl: 'https://www.incibe.es',
    srpRoutingNote: 'Submit via ENISA SRP selecting Spain (INCIBE-CERT) as Coordinator CSIRT.',
  },
  SE: {
    code: 'SE',
    country: 'Sweden',
    csirtName: 'CERT-SE',
    authority: 'MSB — Swedish Civil Contingencies Agency',
    portalUrl: 'https://www.cert.se',
    srpRoutingNote: 'Submit via ENISA SRP selecting Sweden (CERT-SE / MSB) as Coordinator CSIRT.',
  },
};

const COUNTRY_NAME_TO_CODE                                    = {
  austria: 'AT',
  osterreich: 'AT',
  belgium: 'BE',
  belgique: 'BE',
  belgie: 'BE',
  bulgaria: 'BG',
  croatia: 'HR',
  hrvatska: 'HR',
  cyprus: 'CY',
  czechia: 'CZ',
  'czech republic': 'CZ',
  cesko: 'CZ',
  denmark: 'DK',
  danmark: 'DK',
  estonia: 'EE',
  eesti: 'EE',
  finland: 'FI',
  suomi: 'FI',
  france: 'FR',
  germany: 'DE',
  deutschland: 'DE',
  greece: 'GR',
  el: 'GR',
  hellas: 'GR',
  hungary: 'HU',
  magyarorszag: 'HU',
  ireland: 'IE',
  eire: 'IE',
  italy: 'IT',
  italia: 'IT',
  latvia: 'LV',
  latvija: 'LV',
  lithuania: 'LT',
  lietuva: 'LT',
  luxembourg: 'LU',
  malta: 'MT',
  netherlands: 'NL',
  'the netherlands': 'NL',
  nederland: 'NL',
  holland: 'NL',
  poland: 'PL',
  polska: 'PL',
  portugal: 'PT',
  romania: 'RO',
  slovakia: 'SK',
  'slovak republic': 'SK',
  slovensko: 'SK',
  slovenia: 'SI',
  slovenija: 'SI',
  spain: 'ES',
  espana: 'ES',
  sweden: 'SE',
  sverige: 'SE',
};

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

function stripDiacritics(raw        )         {
  return raw.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
}

export function resolveEuMemberStateCode(raw         )                           {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const upper = trimmed.toUpperCase();
  if (upper === 'EL') return 'GR';
  if (Object.prototype.hasOwnProperty.call(EU_CSIRT_CDAC_MAP, upper)) {
    return upper                     ;
  }
  const normalizedName = stripDiacritics(trimmed)
    .toLowerCase()
    .replace(/\s+/g, ' ');
  return COUNTRY_NAME_TO_CODE[normalizedName] ?? null;
}

/**
 * Adds exactly 1 calendar month in UTC with safe month-end clamping
 * (e.g. Jan 31 -> Feb 28 in non-leap years, Feb 29 in leap years; Mar 31 -> Apr 30).
 */
export function addOneCalendarMonthUtc(timestampMs        )       {
  const base = new Date(timestampMs);
  const year = base.getUTCFullYear();
  const month = base.getUTCMonth();
  const day = base.getUTCDate();

  const targetYear = month === 11 ? year + 1 : year;
  const targetMonth = (month + 1) % 12;
  const lastDayOfTargetMonth = new Date(
    Date.UTC(targetYear, targetMonth + 1, 0),
  ).getUTCDate();
  const clampedDay = Math.min(day, lastDayOfTargetMonth);

  return new Date(
    Date.UTC(
      targetYear,
      targetMonth,
      clampedDay,
      base.getUTCHours(),
      base.getUTCMinutes(),
      base.getUTCSeconds(),
      base.getUTCMilliseconds(),
    ),
  );
}

function roundHours(msDiff        )         {
  return Math.round((msDiff / HOUR_MS) * 100) / 100;
}

// ---------------------------------------------------------------------------
// 1. calculateArt14Deadlines
// ---------------------------------------------------------------------------

                                               
                  
                                   
                                       
                                        
               
 

                                         
                                                                   
                
                     
                
                         
                   
                      
                
 

                                 
                                      
                          
                                 
                                      
                                      
               
 

                                       
                  
              
                                  
                                      
                            
                            
                           
                                
                                   
                   
                            
                            
                        
    
            
                             
                             
                         
    
                                       
                            
                                            
                               
                             
                                               
 

export function calculateArt14Deadlines(
  input                              ,
)                       {
  const awareMs = Date.parse(input.awareAt);
  if (Number.isNaN(awareMs)) {
    throw new Error(`Invalid awareAt ISO-8601 timestamp: "${input.awareAt}"`);
  }

  const incidentType                    =
    input.incidentType === 'severe_incident'
      ? 'severe_incident'
      : 'actively_exploited_vulnerability';

  const validSizes                                   = new Set([
    'micro',
    'small',
    'medium',
    'large',
    'standard',
  ]);
  const enterpriseSize                      =
    input.enterpriseSize && validSizes.has(input.enterpriseSize)
      ? input.enterpriseSize
      : 'standard';

  const nowMs =
    input.now !== undefined && !Number.isNaN(Date.parse(input.now))
      ? Date.parse(input.now)
      : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const awareIso = new Date(awareMs).toISOString();

  const earlyWarningMs = awareMs + 24 * HOUR_MS;
  const notificationMs = awareMs + 72 * HOUR_MS;

  let finalReportMs        ;
  let finalReportEstimated = false;
  let finalReportStatutoryNote        ;
  let finalReportArticleRef        ;
  let finalReportLabel        ;

  if (incidentType === 'severe_incident') {
    finalReportMs = addOneCalendarMonthUtc(notificationMs).getTime();
    finalReportEstimated = false;
    finalReportArticleRef = 'EU CRA Article 14(4)(c)';
    finalReportLabel = 'Final Report (+1 Calendar Month UTC from 72h Notification)';
    finalReportStatutoryNote =
      'Under EU CRA Article 14(4)(c), the Final Report for a severe incident is due within 1 month after submission of the 72-hour incident notification.';
  } else {
    finalReportArticleRef = 'EU CRA Article 14(2)(c)';
    finalReportLabel = 'Final Report (14 Days after Corrective / Mitigating Measure)';
    const correctiveMs =
      input.correctiveMeasureAvailableAt !== undefined
        ? Date.parse(input.correctiveMeasureAvailableAt)
        : NaN;
    if (!Number.isNaN(correctiveMs)) {
      finalReportMs = correctiveMs + 14 * DAY_MS;
      finalReportEstimated = false;
      finalReportStatutoryNote = `Computed as 14 calendar days from correctiveMeasureAvailableAt (${new Date(correctiveMs).toISOString()}) per EU CRA Article 14(2)(c).`;
    } else {
      finalReportMs = awareMs + 14 * DAY_MS;
      finalReportEstimated = true;
      finalReportStatutoryNote =
        'Estimated as 14 calendar days from awareAt because correctiveMeasureAvailableAt was not supplied. Under EU CRA Article 14(2)(c), the formal 14-day Final Report clock starts once a corrective or mitigating measure becomes available.';
    }
  }

  const earlyWarningIso = new Date(earlyWarningMs).toISOString();
  const notificationIso = new Date(notificationMs).toISOString();
  const finalReportIso = new Date(finalReportMs).toISOString();

  const earlyWarningRem = roundHours(earlyWarningMs - nowMs);
  const notificationRem = roundHours(notificationMs - nowMs);
  const finalReportRem = roundHours(finalReportMs - nowMs);

  const isMicroOrSmall = enterpriseSize === 'micro' || enterpriseSize === 'small';
  const smeNuance                 = {
    enterpriseSize,
    isMicroOrSmall,
    statutoryClocksUnchanged: true,
    simplifiedAnnexVIIEligible: isMicroOrSmall,
    csirtEnisaSupportAvailable: isMicroOrSmall,
    note: isMicroOrSmall
      ? 'Micro and small enterprises remain strictly subject to the same statutory 24h Early Warning, 72h Notification, and Final Report Article 14 deadlines, but qualify for simplified Annex VII technical documentation and dedicated CSIRT/ENISA SME compliance assistance (CRA Art. 31 / Art. 33).'
      : 'Standard EU CRA Article 14 statutory deadlines (24h Early Warning, 72h Notification, 14d or +1 month Final Report) and full Annex VII technical documentation obligations apply.',
  };

  const earlyArticleRef =
    incidentType === 'severe_incident'
      ? 'EU CRA Article 14(4)(a)'
      : 'EU CRA Article 14(2)(a)';
  const notifArticleRef =
    incidentType === 'severe_incident'
      ? 'EU CRA Article 14(4)(b)'
      : 'EU CRA Article 14(2)(b)';

  const milestones                           = [
    {
      stage: 'early_warning_24h',
      label: 'Early Warning (24h)',
      articleRef: earlyArticleRef,
      dueAt: earlyWarningIso,
      remainingHours: earlyWarningRem,
      overdue: earlyWarningMs < nowMs,
      note: 'Indicates suspected unlawful/malicious exploitation and EU Member States where the product is made available.',
    },
    {
      stage: 'notification_72h',
      label: 'Vulnerability / Incident Notification (72h)',
      articleRef: notifArticleRef,
      dueAt: notificationIso,
      remainingHours: notificationRem,
      overdue: notificationMs < nowMs,
      note: 'Provides initial severity/impact assessment and available corrective or mitigating measures.',
    },
    {
      stage: 'final_report',
      label: finalReportLabel,
      articleRef: finalReportArticleRef,
      dueAt: finalReportIso,
      remainingHours: finalReportRem,
      overdue: finalReportMs < nowMs,
      estimated: finalReportEstimated,
      note: finalReportStatutoryNote,
    },
  ];

  return {
    awareAt: awareIso,
    now: nowIso,
    incidentType,
    enterpriseSize,
    earlyWarningDueAt: earlyWarningIso,
    notificationDueAt: notificationIso,
    finalReportDueAt: finalReportIso,
    finalReportEstimated,
    finalReportStatutoryNote,
    remainingHours: {
      earlyWarning24h: earlyWarningRem,
      notification72h: notificationRem,
      finalReport: finalReportRem,
    },
    overdue: {
      earlyWarning24h: earlyWarningMs < nowMs,
      notification72h: notificationMs < nowMs,
      finalReport: finalReportMs < nowMs,
    },
    milestones,
    smeNuance,
    srpPortalUrl: ENISA_SRP_PORTAL_URL,
    autoSubmissionAllowed: false,
    next_action: { ...MCP_NEXT_ACTION },
    legalDisclaimer: MCP_LEGAL_DISCLAIMER,
  };
}

// ---------------------------------------------------------------------------
// 2. mapNationalCsirtCdac
// ---------------------------------------------------------------------------

                                            
                       
                                
                                 
                                 
 

                               
                           
                                  
                             
                                   

                                             
                    
                                            
                                 
                                  
                                 
                             
                                            
                               
                                
                             
                                               
 

export function mapNationalCsirtCdac(
  input                           ,
)                             {
  const directState = resolveEuMemberStateCode(input.memberState);
  const repState = resolveEuMemberStateCode(input.euRepresentativeState);
  const primaryEuStates = (input.primaryMarketStates ?? [])
    .map((s) => resolveEuMemberStateCode(s))
    .filter((code)                            => code !== null);

  let chosenCode                           = null;
  let routingBasis                    = 'unresolved_requires_eu_nexus';
  let nonEuWaterfallApplied = false;
  let routingExplanation = '';

  if (input.isNonEuManufacturer === true) {
    nonEuWaterfallApplied = true;
    if (directState) {
      chosenCode = directState;
      routingBasis = 'main_eu_establishment';
      routingExplanation = `Non-EU manufacturer waterfall Step 1: EU main establishment resolved to ${EU_CSIRT_CDAC_MAP[directState].country} (${directState}).`;
    } else if (repState) {
      chosenCode = repState;
      routingBasis = 'eu_authorized_representative';
      routingExplanation = `Non-EU manufacturer waterfall Step 2: No main EU establishment specified; routed via EU Authorized Representative in ${EU_CSIRT_CDAC_MAP[repState].country} (${repState}).`;
    } else if (primaryEuStates[0]) {
      chosenCode = primaryEuStates[0];
      routingBasis = 'primary_eu_market_state';
      routingExplanation = `Non-EU manufacturer waterfall Step 3: No EU establishment or Authorized Representative specified; routed to primary EU market/importer Member State ${EU_CSIRT_CDAC_MAP[chosenCode].country} (${chosenCode}).`;
    } else {
      routingBasis = 'unresolved_requires_eu_nexus';
      routingExplanation =
        'Non-EU manufacturer waterfall could not resolve an EU Member State. Identify your main EU establishment, EU Authorized Representative (CRA Art. 15), or primary EU importer/market Member State before filing on ENISA SRP.';
    }
  } else if (directState) {
    chosenCode = directState;
    routingBasis = 'main_eu_establishment';
    routingExplanation = `Main EU establishment resolved to ${EU_CSIRT_CDAC_MAP[directState].country} (${directState}).`;
  } else if (repState) {
    nonEuWaterfallApplied = true;
    chosenCode = repState;
    routingBasis = 'eu_authorized_representative';
    routingExplanation = `Provided memberState "${input.memberState ?? ''}" is not an EU Member State; applied non-EU waterfall via EU Authorized Representative in ${EU_CSIRT_CDAC_MAP[repState].country} (${repState}).`;
  } else if (primaryEuStates[0]) {
    nonEuWaterfallApplied = true;
    chosenCode = primaryEuStates[0];
    routingBasis = 'primary_eu_market_state';
    routingExplanation = `Provided memberState "${input.memberState ?? ''}" is not an EU Member State; applied non-EU waterfall to primary EU market Member State ${EU_CSIRT_CDAC_MAP[chosenCode].country} (${chosenCode}).`;
  } else {
    nonEuWaterfallApplied = Boolean(input.memberState && input.memberState.trim().length > 0);
    routingBasis = 'unresolved_requires_eu_nexus';
    routingExplanation =
      'Unable to resolve an EU-27 Member State. Supply a valid EU-27 ISO alpha-2 code (e.g. DE, FR, IE, NL), EU country name, euRepresentativeState, or primaryMarketStates.';
  }

  const csirt = chosenCode ? EU_CSIRT_CDAC_MAP[chosenCode] : null;

  const srpRoutingChecklist           = csirt
    ? [
        `1. Authenticate manually to the ENISA Single Reporting Platform (${ENISA_SRP_PORTAL_URL}) using EU Login + MFA with your Assigned Representative account.`,
        `2. Select ${csirt.country} (${csirt.code}) — ${csirt.csirtName} (${csirt.authority}) as your Coordinator CSIRT (CDaC).`,
        '3. Confirm all EU Member States where the affected product with digital elements is made available so SRP routes simultaneous notification to ENISA and relevant CSIRTs.',
        '4. Paste your verified Early Warning (24h), Notification (72h), or Final Report payload manually — CRA-Switch never auto-submits to ENISA.',
        '5. Archive the SRP submission receipt and signed OpenVEX/SBOM bundle in your immutable Article 14 audit trail.',
      ]
    : [
        `1. Determine your EU regulatory nexus in order: (a) main EU establishment, (b) EU Authorized Representative (CRA Art. 15), or (c) primary EU importer/market Member State.`,
        `2. Re-run map_national_csirt_cdac with that EU-27 Member State code to obtain the exact Coordinator CSIRT (CDaC).`,
        `3. Authenticate manually to ENISA SRP (${ENISA_SRP_PORTAL_URL}) via EU Login + MFA — CRA-Switch never auto-submits notifications.`,
      ];

  return {
    resolved: csirt !== null,
    memberStateCode: chosenCode,
    csirt,
    routingBasis,
    nonEuWaterfallApplied,
    routingExplanation,
    srpPortalUrl: ENISA_SRP_PORTAL_URL,
    autoSubmissionAllowed: false,
    srpRoutingChecklist,
    next_action: { ...MCP_NEXT_ACTION },
    legalDisclaimer: MCP_LEGAL_DISCLAIMER,
  };
}

// ---------------------------------------------------------------------------
// 3. triageCveCraArt14
// ---------------------------------------------------------------------------

                                
                         
                                
                                      
                            
                             
                                     

                                         
                      
                   
                     
                                   
                                                
                                  
                   
                                       
                                        
               
 

                                     
                        
             
                 
                  
                             
                    
                  
                  
                       
 

                                          
                              
                                   
                                 
                           
                                 
                                
                          
                                       
                                   
                    
                             
                                            
                               
                             
                                               
 

const VULN_ID_REGEX = /\b(?:CVE-\d{4}-\d{4,7}|EUVD-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/gi;

function extractIdentifiers(identifier         , summary         )           {
  const seen = new Set        ();
  const addId = (raw        )       => {
    const norm = raw.trim().toUpperCase();
    if (norm) seen.add(norm);
  };

  if (identifier && identifier.trim().length > 0) {
    const trimmed = identifier.trim();
    const matches = trimmed.match(VULN_ID_REGEX);
    if (matches && matches.length > 0) {
      for (const m of matches) addId(m);
    } else {
      addId(trimmed);
    }
  }

  if (summary && summary.trim().length > 0) {
    const matches = summary.match(VULN_ID_REGEX);
    if (matches) {
      for (const m of matches) addId(m);
    }
  }

  return Array.from(seen);
}

function matchFeedSignals(
  identifiers          ,
  feedItems                   ,
)                       {
  if (identifiers.length === 0 || feedItems.length === 0) return [];
  const idSet = new Set(identifiers.map((s) => s.toUpperCase()));
  const matched                       = [];

  for (const item of feedItems) {
    const itemId = item.id?.trim().toUpperCase();
    const itemCve = item.cveId?.trim().toUpperCase();
    const itemEuvd = item.euvdId?.trim().toUpperCase();

    const directHit =
      (itemId && idSet.has(itemId)) ||
      (itemCve && idSet.has(itemCve)) ||
      (itemEuvd && idSet.has(itemEuvd));

    const refHit =
      !directHit &&
      (item.references ?? []).some((ref) => {
        const refUp = ref.toUpperCase();
        for (const id of idSet) {
          if (refUp.includes(id)) return true;
        }
        return false;
      });

    if (directHit || refHit) {
      matched.push({
        source: item.source,
        id: item.id,
        ...(item.cveId ? { cveId: item.cveId } : {}),
        ...(item.euvdId ? { euvdId: item.euvdId } : {}),
        activelyExploited: item.activelyExploited,
        dateAdded: item.dateAdded,
        summary: item.summary,
        purls: [...(item.purls ?? [])],
        references: [...(item.references ?? [])],
      });
    }
  }

  return matched;
}

export function triageCveCraArt14(
  input                        ,
  feedItems                    = [],
)                          {
  const nowMs =
    input.now !== undefined && !Number.isNaN(Date.parse(input.now))
      ? Date.parse(input.now)
      : Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const extractedIdentifiers = extractIdentifiers(input.identifier, input.summary);
  const primaryIdentifier = extractedIdentifiers[0] ?? null;
  const exploitSignals = matchFeedSignals(extractedIdentifiers, feedItems);

  const hasActiveFeedSignal = exploitSignals.some(
    (sig) =>
      sig.activelyExploited === true ||
      sig.source === 'cisa_kev' ||
      sig.source === 'enisa_euvd',
  );
  const hasExplicitEvidence =
    input.activeExploitationEvidence === true ||
    (typeof input.activeExploitationEvidence === 'string' &&
      input.activeExploitationEvidence.trim().length > 0);

  const euMarketInScope = input.euMarket !== false;
  const effectiveAwareAt =
    input.awareAt && !Number.isNaN(Date.parse(input.awareAt))
      ? new Date(Date.parse(input.awareAt)).toISOString()
      : nowIso;

  // 1. Out of EU market scope
  if (!euMarketInScope) {
    return {
      verdict: 'out_of_scope_non_eu',
      primaryIdentifier,
      extractedIdentifiers,
      euMarketInScope: false,
      statutoryClockStarted: false,
      triageSlaHours: null,
      exploitSignals,
      rationale:
        'Product is indicated as not made available on the EU market (euMarket: false). EU CRA Article 14 reporting obligations apply only to products with digital elements placed or made available on the EU market.',
      recommendedSteps: [
        'Confirm no EU distributors, importers, or SaaS/self-hosted EU customer deployments place this product on the EU market.',
        'Retain standard vulnerability remediation and VEX documentation for non-EU regulatory regimes.',
      ],
      srpPortalUrl: ENISA_SRP_PORTAL_URL,
      autoSubmissionAllowed: false,
      next_action: { ...MCP_NEXT_ACTION },
      legalDisclaimer: MCP_LEGAL_DISCLAIMER,
    };
  }

  // 2. Documented not_affected (VEX / reachability suppression already established)
  if (input.notAffectedDocumented === true) {
    return {
      verdict: 'not_affected_documented',
      primaryIdentifier,
      extractedIdentifiers,
      euMarketInScope: true,
      statutoryClockStarted: false,
      triageSlaHours: null,
      exploitSignals,
      rationale:
        'Documented VEX not_affected determination provided. No EU CRA Article 14 notification is required when the shipped product is verified not affected; preserve signed OpenVEX evidence for market surveillance audits.',
      recommendedSteps: [
        'Publish or update your Ed25519-signed OpenVEX justification in `.cra-vex.json` / `/.well-known/vex.json`.',
        'Archive the reachability/mitigation rationale in your Annex VII technical file.',
      ],
      srpPortalUrl: ENISA_SRP_PORTAL_URL,
      autoSubmissionAllowed: false,
      next_action: { ...MCP_NEXT_ACTION },
      legalDisclaimer: MCP_LEGAL_DISCLAIMER,
    };
  }

  // 3. Severe incident having an impact on the security of the product (Art. 14(3)-(4))
  if (input.incidentType === 'severe_incident') {
    const deadlines = calculateArt14Deadlines({
      awareAt: effectiveAwareAt,
      incidentType: 'severe_incident',
      enterpriseSize: input.enterpriseSize,
      now: nowIso,
    });
    return {
      verdict: 'reportable_art14_severe_incident',
      primaryIdentifier,
      extractedIdentifiers,
      euMarketInScope: true,
      statutoryClockStarted: true,
      triageSlaHours: null,
      exploitSignals,
      deadlines,
      rationale:
        'Severe incident impacting product security is reportable under EU CRA Article 14(3)-(4). Statutory 24h Early Warning, 72h Incident Notification, and +1 month Final Report clocks apply from awareness.',
      recommendedSteps: [
        `Prepare manual Early Warning for ENISA SRP (${ENISA_SRP_PORTAL_URL}) before ${deadlines.earlyWarningDueAt}.`,
        `Prepare 72h Incident Notification before ${deadlines.notificationDueAt} and +1 month Final Report before ${deadlines.finalReportDueAt}.`,
        'Notify impacted EU users under Article 14(8) where appropriate and preserve an immutable incident audit trail.',
      ],
      srpPortalUrl: ENISA_SRP_PORTAL_URL,
      autoSubmissionAllowed: false,
      next_action: { ...MCP_NEXT_ACTION },
      legalDisclaimer: MCP_LEGAL_DISCLAIMER,
    };
  }

  // 4. Confirmed actively exploited vulnerability in shipped product (Art. 14(1)-(2))
  if (hasExplicitEvidence) {
    const deadlines = calculateArt14Deadlines({
      awareAt: effectiveAwareAt,
      incidentType: 'actively_exploited_vulnerability',
      enterpriseSize: input.enterpriseSize,
      correctiveMeasureAvailableAt: input.correctiveMeasureAvailableAt,
      now: nowIso,
    });
    return {
      verdict: 'reportable_art14_24h_clock',
      primaryIdentifier,
      extractedIdentifiers,
      euMarketInScope: true,
      statutoryClockStarted: true,
      triageSlaHours: null,
      exploitSignals,
      deadlines,
      rationale: `Confirmed evidence of active exploitation${primaryIdentifier ? ` for ${primaryIdentifier}` : ''} in a product made available on the EU market triggers EU CRA Article 14(1)-(2) statutory reporting deadlines (24h Early Warning, 72h Vulnerability Notification, 14d Final Report after fix).`,
      recommendedSteps: [
        `Submit manual Early Warning via ENISA SRP (${ENISA_SRP_PORTAL_URL}) before ${deadlines.earlyWarningDueAt}.`,
        `Submit 72h Vulnerability Notification before ${deadlines.notificationDueAt} and track 14-day Final Report deadline (${deadlines.finalReportDueAt}).`,
        'Issue parallel Article 14(8) customer security advisory and signed OpenVEX update.',
      ],
      srpPortalUrl: ENISA_SRP_PORTAL_URL,
      autoSubmissionAllowed: false,
      next_action: { ...MCP_NEXT_ACTION },
      legalDisclaimer: MCP_LEGAL_DISCLAIMER,
    };
  }

  // 5. Public KEV / EUVD active exploitation signal WITHOUT vendor confirmation yet -> 4h internal triage SLA
  if (hasActiveFeedSignal) {
    const triageSlaDueAt = new Date(nowMs + 4 * HOUR_MS).toISOString();
    return {
      verdict: 'triage_required_4h_sla',
      primaryIdentifier,
      extractedIdentifiers,
      euMarketInScope: true,
      statutoryClockStarted: false,
      triageSlaHours: 4,
      triageSlaDueAt,
      exploitSignals,
      rationale: `${primaryIdentifier ?? 'Identifier'} matches an active-exploitation intelligence feed (${Array.from(new Set(exploitSignals.map((s) => s.source))).join(', ')}), but active exploitation in your specific shipped product is not yet human-confirmed. Internal 4-hour triage SLA applies; the statutory 24-hour ENISA Article 14 clock does NOT start until confirmation.`,
      recommendedSteps: [
        `Complete internal reachability & ship-verification triage within 4 hours (by ${triageSlaDueAt}).`,
        'If verified NOT reachable/shipped: document signed OpenVEX `not_affected` justification (no ENISA filing).',
        'If confirmed actively exploited in your shipped product: re-run with `activeExploitationEvidence: true` or open a monitored Article 14 clock immediately.',
      ],
      srpPortalUrl: ENISA_SRP_PORTAL_URL,
      autoSubmissionAllowed: false,
      next_action: { ...MCP_NEXT_ACTION },
      legalDisclaimer: MCP_LEGAL_DISCLAIMER,
    };
  }

  // 6. No active exploitation signal and no severe incident -> not currently Art. 14 reportable
  return {
    verdict: 'not_currently_art14_reportable',
    primaryIdentifier,
    extractedIdentifiers,
    euMarketInScope: true,
    statutoryClockStarted: false,
    triageSlaHours: null,
    exploitSignals,
    rationale: `${primaryIdentifier ? `${primaryIdentifier} has` : 'Provided input has'} no confirmed active-exploitation signal in CISA KEV / ENISA EUVD / supplied evidence and is not flagged as a severe incident. EU CRA Article 14 mandatory 24h reporting applies to actively exploited vulnerabilities and severe incidents (voluntary reporting remains optional).`,
    recommendedSteps: [
      'Continue standard CRA Annex I Part II vulnerability handling, patching, and SBOM/VEX hygiene.',
      'Monitor continuously for CISA KEV / ENISA EUVD escalation — if active exploitation emerges, re-triage immediately.',
    ],
    srpPortalUrl: ENISA_SRP_PORTAL_URL,
    autoSubmissionAllowed: false,
    next_action: { ...MCP_NEXT_ACTION },
    legalDisclaimer: MCP_LEGAL_DISCLAIMER,
  };
}
