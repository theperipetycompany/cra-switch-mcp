/**
 * Section 0 Hard Non-Negotiable Outreach & Automation Guardrails + Loop A Ecosystem Filter.
 * Zero external runtime dependencies; compatible with Cloudflare Workers & Node 22.
 */

             
                        
                  
                
                            
                           
                    
import { parsePurl } from './lockfiles.js';

export const SOFTWARE_PACKAGE_ECOSYSTEMS = [
  'npm',
  'pypi',
  'cargo',
  'golang',
  'maven',
  'gem',
  'nuget',
]         ;

                                                                                    

/** Hard role-account email blocklist regex (Section 0 v3 guardrail). */
export const GTM_ROLE_BLOCKLIST_REGEX =
  /^(security|psirt|vuln|cert|abuse|dpo|privacy|infosec|hostmaster|postmaster)@/i;

/** Statutory classification badges for Loop A supply-chain advisories. */
export const GTM_CLASSIFICATION_BADGES                                            = {
  ACTIVE_EXPLOITATION: '[ACTIVE EXPLOITATION — POTENTIAL EU CRA ART. 14 TRIGGER]',
  WATCHLIST_ONLY: '[WATCHLIST ONLY — NOT YET MANDATORY UNDER CRA ART. 14]',
}         ;

/** All 27 EU Member States + EU union code (GDPR / UWG cold-outreach protection). */
export const EU_MEMBER_STATE_CODES = new Set        ([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI',
  'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU',
  'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
  'EU',
]);

/** EEA + CH + CASL (CA) + Australian Spam Act (AU) explicitly blocked country codes. */
const BLOCKED_EXTRA_COUNTRY_CODES = new Set        (['IS', 'LI', 'NO', 'CH', 'CA', 'AU']);

const EU_TLD_SET = new Set        ([
  ...Array.from(EU_MEMBER_STATE_CODES).map((c) => `.${c.toLowerCase()}`),
  '.is',
  '.li',
  '.no',
  '.ch',
  '.ca',
  '.au',
]);

const SECURITY_MAILBOX_KEYWORDS = [
  'security',
  'psirt',
  'cert',
  'csirt',
  'abuse',
  'vuln',
  'vulnerability',
  'infosec',
  'secops',
  'bugbounty',
  'disclosure',
  'cve',
  'sirt',
  'dpo',
  'privacy',
  'hostmaster',
  'postmaster',
]         ;

const FREE_PERSONAL_WEBMAIL_DOMAINS = new Set        ([
  'gmail.com',
  'googlemail.com',
  'outlook.com',
  'outlook.co.uk',
  'hotmail.com',
  'hotmail.co.uk',
  'live.com',
  'live.co.uk',
  'yahoo.com',
  'yahoo.co.uk',
  'btinternet.com',
  'btopenworld.com',
  'sky.com',
  'virginmedia.com',
  'talktalk.net',
  'blueyonder.co.uk',
  'ntlworld.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'proton.me',
  'protonmail.com',
  'pm.me',
  'tutanota.com',
  'tuta.io',
  'gmx.de',
  'gmx.net',
  'gmx.at',
  'web.de',
  't-online.de',
  'orange.fr',
  'free.fr',
  'laposte.net',
  'libero.it',
  'wp.pl',
  'onet.pl',
  'seznam.cz',
  'ziggo.nl',
  'kpnmail.nl',
]);

                                      
                 
                      
                       
                           
                            
                                                                                                 
                    
 

function isSecurityMailboxEmail(email        , localPart        )          {
  if (GTM_ROLE_BLOCKLIST_REGEX.test(email)) return true;
  const lower = localPart.toLowerCase();
  const base = lower.split('+')[0] ?? lower;
  const tokens = base.split(/[-_.]+/).filter(Boolean);
  for (const kw of SECURITY_MAILBOX_KEYWORDS) {
    if (base === kw || tokens.includes(kw)) {
      return true;
    }
  }
  return false;
}

function isValidHttpsUrl(raw                    )          {
  if (!raw || raw.trim().length === 0) return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === 'https:' && parsed.hostname.includes('.');
  } catch {
    return false;
  }
}

function isUkCorporateEntity(legalEntityType                    )          {
  if (!legalEntityType) return false;
  const norm = legalEntityType.trim().toLowerCase();
  return norm === 'ltd' || norm === 'plc';
}

function isSecuritySourcePath(sourcePath        )          {
  const norm = sourcePath.replace(/\\/g, '/').trim().toLowerCase();
  const base = norm.slice(norm.lastIndexOf('/') + 1);
  return (
    base === 'security.md' ||
    base === 'security.txt' ||
    base === 'security.rst' ||
    base === 'security.adoc' ||
    norm.endsWith('/.well-known/security.txt')
  );
}

/**
 * Enforces Section 0 hard non-negotiable guardrails (CRA-Switch v3 — US & UK Corporate ONLY):
 * - Blocks auto-filing to ENISA
 * - Blocks public shadow "Red Alert" portals for non-opted-in orgs
 * - Blocks unsolicited GitHub Issues / PRs on third-party repos
 * - Blocks SECURITY.md / security.txt sources and security@/psirt@/vuln@/cert@/abuse@/dpo@/privacy@/infosec@/hostmaster@/postmaster@ mailboxes
 * - Strictly allows ONLY `countryCode === 'US'` (corporate email) OR `countryCode === 'GB'` with
 *   `legalEntityType` in `['Ltd', 'PLC']` (case-insensitive) AND valid `https://` `contactSourceUrl`
 * - Hard-rejects ALL 27 EU/EEA countries, Canada (CA / CASL), Australia (AU / Spam Act),
 *   UK sole traders/partnerships, personal free webmail, and missing/other country codes.
 */
export function evaluateOutreachTarget(input                     )                           {
  const reasons           = [];
  let blockedRule                                         ;

  const recordBlock = (
    rule                                                      ,
    reason        ,
  )       => {
    if (!blockedRule) blockedRule = rule;
    reasons.push(reason);
  };

  if (input.actionType === 'auto_enisa_filing') {
    recordBlock(
      'auto_enisa_filing',
      'CRA-Switch NEVER auto-submits Article 14 reports to ENISA; manual vendor submission via EU Login + MFA is mandatory.',
    );
  }

  if (input.actionType === 'shadow_red_alert' && input.optedIn !== true) {
    recordBlock(
      'shadow_red_alert',
      'Publishing public/indexable Red Alert or Active KEV shadow portals for non-opted-in organizations is prohibited.',
    );
  }

  if (
    (input.actionType === 'github_issue' || input.actionType === 'github_pr') &&
    input.optedIn !== true
  ) {
    recordBlock(
      'unsolicited_issue_pr',
      'Opening unsolicited GitHub Issues or Pull Requests on third-party repositories is prohibited.',
    );
  }

  if (input.sourcePath && isSecuritySourcePath(input.sourcePath)) {
    recordBlock(
      'security_mailbox',
      `Contacts sourced from vulnerability disclosure files (${input.sourcePath}) must NEVER be used for sales or outreach.`,
    );
  }

  const isEmailOrProspectCheck =
    input.actionType === undefined ||
    input.actionType === 'email' ||
    input.email !== undefined ||
    input.countryCode !== undefined;

  const countryUpper = input.countryCode?.trim().toUpperCase() ?? '';
  const isEuCountry = countryUpper.length > 0 && EU_MEMBER_STATE_CODES.has(countryUpper);

  if (input.email && input.email.trim().length > 0) {
    const email = input.email.trim().toLowerCase();
    const atIdx = email.lastIndexOf('@');
    if (atIdx <= 0 || atIdx === email.length - 1) {
      recordBlock('eu_personal_email', `Invalid email address: ${input.email}`);
    } else {
      const localPart = email.slice(0, atIdx);
      const rawDomain = email.slice(atIdx + 1);
      const hasTrailingDot = rawDomain.endsWith('.');
      const domain = rawDomain.replace(/\.+$/, '');

      if (isSecurityMailboxEmail(email, localPart)) {
        recordBlock(
          'security_mailbox',
          `Security/role mailbox (${email}) is strictly blocked from outreach.`,
        );
      }

      if (!domain) {
        recordBlock('eu_personal_email', `Invalid email address domain: ${input.email}`);
      } else {
        const lastDot = domain.lastIndexOf('.');
        const tld = lastDot !== -1 ? domain.slice(lastDot) : '';
        const isBlockedTld = EU_TLD_SET.has(tld);
        const isFreeWebmail = FREE_PERSONAL_WEBMAIL_DOMAINS.has(domain);

        if (isBlockedTld && input.optedIn !== true) {
          recordBlock(
            'eu_personal_email',
            `Cold outreach to restricted jurisdiction TLD (${tld}) is blocked under v3 guardrails.`,
          );
        } else if (isFreeWebmail && input.optedIn !== true) {
          recordBlock(
            'eu_personal_email',
            `Personal free-webmail address (${domain}) is blocked from outbound prospecting.`,
          );
        } else if (hasTrailingDot && input.optedIn !== true) {
          recordBlock(
            'eu_personal_email',
            `Trailing-dot FQDN email address (${input.email}) is rejected under v3 guardrails.`,
          );
        }
      }
    }
  }

  if (isEmailOrProspectCheck && input.optedIn !== true) {
    if (!countryUpper) {
      recordBlock(
        'eu_personal_email',
        'Missing countryCode: v3 outreach strictly requires US or UK (GB) corporate jurisdiction.',
      );
    } else if (isEuCountry) {
      recordBlock(
        'eu_personal_email',
        `Cold outreach to EU member-state prospect (${countryUpper}) is blocked under GDPR / German UWG guardrails.`,
      );
    } else if (BLOCKED_EXTRA_COUNTRY_CODES.has(countryUpper)) {
      recordBlock(
        'eu_personal_email',
        `Cold outreach to restricted jurisdiction (${countryUpper}: EEA/CASL/AU Spam Act) is blocked.`,
      );
    } else if (countryUpper === 'GB') {
      if (!isUkCorporateEntity(input.legalEntityType)) {
        recordBlock(
          'eu_personal_email',
          'UK (GB) outreach requires explicit corporate legalEntityType ("Ltd" or "PLC"); sole traders and partnerships are blocked under PECR.',
        );
      }
      if (!isValidHttpsUrl(input.contactSourceUrl)) {
        recordBlock(
          'eu_personal_email',
          'UK (GB) corporate outreach requires a valid public https:// contactSourceUrl.',
        );
      }
    } else if (countryUpper !== 'US') {
      recordBlock(
        'eu_personal_email',
        `Jurisdiction "${countryUpper}" is not allowlisted; only US and UK (GB) corporate prospects are permitted.`,
      );
    }
  }

  if (reasons.length > 0) {
    return {
      allowed: false,
      reasons,
      blockedRule,
    };
  }

  return {
    allowed: true,
    reasons: [],
  };
}

/**
 * Checks whether an ecosystem identifier belongs to a supported software package ecosystem
 * for Loop A supply-chain advisories (`npm`, `pypi`, `cargo`, `golang`, `maven`, `gem`, `nuget`).
 */
export function isSoftwarePackageEcosystem(ecosystem                           )          {
  if (!ecosystem) return false;
  const lower = ecosystem.trim().toLowerCase();
  if (lower === 'npm') return true;
  if (lower === 'pypi' || lower === 'python' || lower === 'pip') return true;
  if (lower === 'cargo' || lower === 'crates.io' || lower === 'rust') return true;
  if (lower === 'golang' || lower === 'go') return true;
  if (lower === 'maven' || lower === 'java') return true;
  if (lower === 'gem' || lower === 'rubygems' || lower === 'ruby') return true;
  if (lower === 'nuget' || lower === 'dotnet' || lower === '.net') return true;
  return false;
}

                                              
                         
                              
                      
                        
                     
                         
                     
 

/**
 * Classifies an advisory's EU CRA Article 14 applicability:
 * - `active_exploitation_art14`: confirmed actively exploited (CISA KEV, ENISA EUVD, or activelyExploited)
 * - `watchlist_only`: high EPSS (>= 0.70) or public PoC without confirmed active exploitation
 */
export function classifyAdvisoryApplicability(
  item                             ,
)                        {
  if (
    item.inCisaKev === true ||
    item.inEnisaEuvd === true ||
    item.source === 'cisa_kev' ||
    item.source === 'enisa_euvd' ||
    item.activelyExploited === true
  ) {
    return 'active_exploitation_art14';
  }
  return 'watchlist_only';
}

/**
 * Determines whether an advisory qualifies for the Loop A public software-ecosystem feed:
 * must target a software package ecosystem AND be either actively exploited (Art. 14 trigger)
 * OR high-signal watchlist (`epssScore >= 0.70` or `hasPublicPoc === true`).
 */
export function shouldIncludeInAdvisoryFeed(item                             )          {
  if (!isSoftwarePackageEcosystem(item.ecosystem)) return false;
  if (classifyAdvisoryApplicability(item) === 'active_exploitation_art14') return true;
  if (typeof item.epssScore === 'number' && item.epssScore >= 0.7) return true;
  if (item.hasPublicPoc === true) return true;
  return false;
}

                                                         
                     
                     
                         
                      
                        
  

function inferFeedItemEcosystem(item                         )                     {
  const candidates           = [];

  if (item.ecosystem && item.ecosystem.trim().length > 0) {
    candidates.push(item.ecosystem.trim());
  }
  for (const range of item.affectedRanges ?? []) {
    if (range?.ecosystem && range.ecosystem.trim().length > 0) {
      candidates.push(range.ecosystem.trim());
    }
  }
  for (const purl of item.purls ?? []) {
    const parsed = parsePurl(purl);
    if (parsed) {
      candidates.push(parsed.ecosystem);
      continue;
    }
    const match = /^pkg:([a-z0-9.+-]+)\//i.exec(purl.trim());
    if (match?.[1]) {
      candidates.push(match[1].toLowerCase());
    }
  }

  for (const candidate of candidates) {
    if (isSoftwarePackageEcosystem(candidate)) {
      return candidate;
    }
  }
  return candidates[0];
}

/**
 * Classifies an ExploitFeedItem for CRA-Switch v3 Loop A GTM advisory drafting:
 * - Strictly filters to the 7 software package ecosystems (npm, pypi, cargo, golang, maven, gem, nuget).
 *   Returns `null` for OS-kernel, hardware, browser, or appliance CVEs.
 * - Returns `'ACTIVE_EXPLOITATION'` for CISA KEV / ENISA EUVD / actively exploited items.
 * - Returns `'WATCHLIST_ONLY'` when `epssScore >= 0.70` or `hasPublicPoc === true`.
 * - Returns `null` otherwise.
 */
export function classifyGtmAdvisory(
  item                         ,
)                                   {
  const eco = inferFeedItemEcosystem(item);
  if (!isSoftwarePackageEcosystem(eco)) {
    return null;
  }

  if (
    item.source === 'cisa_kev' ||
    item.source === 'enisa_euvd' ||
    item.activelyExploited === true ||
    item.inCisaKev === true ||
    item.inEnisaEuvd === true
  ) {
    return 'ACTIVE_EXPLOITATION';
  }

  if (
    (typeof item.epssScore === 'number' && item.epssScore >= 0.7) ||
    item.hasPublicPoc === true
  ) {
    return 'WATCHLIST_ONLY';
  }

  return null;
}

                                              
                      
                       
                     
                     
                        
 

/**
 * Renders a CAN-SPAM / PECR-compliant plain-text outreach email pointing strictly to a
 * private, `noindex`, 7-day ephemeral clean/informational OpenVEX preview URL.
 * Throws if `postalAddress` is empty or `previewUrl` is not a valid `https://.../preview/...` URL.
 */
export function renderCompliantOutreachEmail(input                             )   
                  
               
  {
  const companyName = input.companyName.trim();
  const publicRepo = input.publicRepo.trim();
  const postalAddress = input.postalAddress.trim();
  const previewUrl = input.previewUrl.trim();

  if (!companyName) {
    throw new Error('renderCompliantOutreachEmail requires a non-empty companyName');
  }
  if (!publicRepo) {
    throw new Error('renderCompliantOutreachEmail requires a non-empty publicRepo');
  }
  if (!postalAddress) {
    throw new Error(
      'renderCompliantOutreachEmail requires a non-empty CAN-SPAM physical postalAddress',
    );
  }

  let parsedUrl     ;
  try {
    parsedUrl = new URL(previewUrl);
  } catch {
    throw new Error(`Invalid previewUrl: "${input.previewUrl}"`);
  }
  if (
    parsedUrl.protocol !== 'https:' ||
    !parsedUrl.hostname.includes('.') ||
    !/^\/preview\/[^/]+/.test(parsedUrl.pathname)
  ) {
    throw new Error(
      `previewUrl must be a valid https://.../preview/... URL, got "${input.previewUrl}"`,
    );
  }

  const greetingName = input.contactName?.trim() || `${companyName} team`;
  const subject = `Signed OpenVEX buyer-proof preview for ${publicRepo}`;
  const body = [
    `Hi ${greetingName},`,
    '',
    `EU enterprise buyers are starting to ask commercial software vendors for machine-readable EU Cyber Resilience Act (CRA) Article 14 readiness artifacts alongside public SDKs and CLIs.`,
    '',
    `I generated a private, non-indexed, read-only CycloneDX + Ed25519-signed OpenVEX buyer-proof preview for ${publicRepo} (purely informational — expires automatically in 7 days):`,
    '',
    `${previewUrl}`,
    '',
    `CRA-Switch is free for public GitHub repositories if you ever want a live /.well-known/vex.json endpoint and README posture badge for EU procurement reviews.`,
    '',
    `If this isn't relevant to your team, just reply "no" and I will permanently suppress your address.`,
    '',
    '—',
    'CRA-Switch · https://craswitch.dev',
    postalAddress,
  ].join('\n');

  return { subject, body };
}
