/**
 * Exploit feed normalizers (CISA KEV, ENISA EUVD, OSV/GHSA) and deterministic
 * production-PURL + semver range matcher with `.cra-vex.json` suppression support.
 */

             
                       
                   
                    
                  
               
                
                   
                
                  
                 
                    
import { canonicalJson, sha256Hex } from './crypto-utils.js';
import { buildPurl, normalizeEcosystemName, normalizePypiName, parsePurl } from './lockfiles.js';

                                    
                   
                                          
 

                                       
                                                                                                        
                                
                                                                                    
                       
                                                                                
                      
 

// ---------------------------------------------------------------------------
// Semver / Ecosystem Version Comparison
// ---------------------------------------------------------------------------

                         
                 
                                     
 

function parseVersion(raw        )                {
  let cleaned = raw.trim();
  if (/^[vV]\d/.test(cleaned)) {
    cleaned = cleaned.slice(1);
  }
  // Strip build metadata (+...)
  const plusIdx = cleaned.indexOf('+');
  if (plusIdx !== -1) {
    cleaned = cleaned.slice(0, plusIdx);
  }

  let corePart = cleaned;
  let prePart = '';
  const dashIdx = cleaned.indexOf('-');
  if (dashIdx !== -1) {
    corePart = cleaned.slice(0, dashIdx);
    prePart = cleaned.slice(dashIdx + 1);
  } else {
    // Handle Python-style prereleases like 1.2.3rc1, 1.2.3a1, 1.2.3b2
    const pyPre = /^(\d+(?:\.\d+)*)(a|b|rc|alpha|beta|dev)(\d*)$/i.exec(cleaned);
    if (pyPre && pyPre[1] && pyPre[2]) {
      corePart = pyPre[1];
      prePart = pyPre[3] ? `${pyPre[2].toLowerCase()}.${pyPre[3]}` : pyPre[2].toLowerCase();
    }
  }

  const core = corePart
    .split('.')
    .map((seg) => {
      const m = /^\d+/.exec(seg);
      return m ? Number.parseInt(m[0], 10) : 0;
    });

  const prerelease                         = prePart
    ? prePart.split('.').map((seg) => (/^\d+$/.test(seg) ? Number.parseInt(seg, 10) : seg.toLowerCase()))
    : [];

  return { core, prerelease };
}

/**
 * Deterministic version comparator returning -1, 0, or 1.
 */
export function compareVersions(a        , b        )         {
  const va = parseVersion(a);
  const vb = parseVersion(b);
  const maxCore = Math.max(va.core.length, vb.core.length);
  for (let i = 0; i < maxCore; i++) {
    const na = va.core[i] ?? 0;
    const nb = vb.core[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }

  const aHasPre = va.prerelease.length > 0;
  const bHasPre = vb.prerelease.length > 0;
  if (!aHasPre && !bHasPre) return 0;
  if (aHasPre && !bHasPre) return -1;
  if (!aHasPre && bHasPre) return 1;

  const maxPre = Math.max(va.prerelease.length, vb.prerelease.length);
  for (let i = 0; i < maxPre; i++) {
    const pa = va.prerelease[i];
    const pb = vb.prerelease[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    if (pa === pb) continue;
    if (typeof pa === 'number' && typeof pb === 'number') {
      return pa < pb ? -1 : 1;
    }
    if (typeof pa === 'number') return -1;
    if (typeof pb === 'number') return 1;
    return pa < pb ? -1 : 1;
  }
  return 0;
}

function normalizeVersionToken(v        )         {
  const trimmed = v.trim();
  return /^[vV]\d/.test(trimmed) ? trimmed.slice(1) : trimmed;
}

/**
 * Checks whether `version` falls within an AffectedPackageRange (`introduced` inclusive,
 * `fixed` exclusive, `lastAffected` inclusive, or listed in `exactVersions`).
 */
export function isVersionInRange(
  version        ,
  range                                                                                       ,
)          {
  const normVer = normalizeVersionToken(version);

  if (range.exactVersions && range.exactVersions.length > 0) {
    for (const exact of range.exactVersions) {
      if (normalizeVersionToken(exact) === normVer || compareVersions(version, exact) === 0) {
        return true;
      }
    }
  }

  if (
    range.introduced === undefined &&
    range.fixed === undefined &&
    range.lastAffected === undefined
  ) {
    return false;
  }

  if (range.introduced !== undefined && range.introduced !== '0' && range.introduced !== '*') {
    if (compareVersions(version, range.introduced) < 0) {
      return false;
    }
  }

  if (range.fixed !== undefined && range.fixed.trim().length > 0) {
    if (compareVersions(version, range.fixed) >= 0) {
      return false;
    }
  }

  if (range.lastAffected !== undefined && range.lastAffected.trim().length > 0) {
    if (compareVersions(version, range.lastAffected) > 0) {
      return false;
    }
  }

  return true;
}

// ---------------------------------------------------------------------------
// Helpers for Feed Normalization
// ---------------------------------------------------------------------------

function extractUrlsFromText(text        )           {
  const matches = text.match(/https?:\/\/[^\s;,)"'>]+/g);
  return matches ? Array.from(new Set(matches)) : [];
}

function extractCveId(candidates                           )                     {
  for (const cand of candidates) {
    if (!cand) continue;
    const m = /\bCVE-\d{4}-\d{4,}\b/i.exec(cand);
    if (m) return m[0].toUpperCase();
  }
  return undefined;
}

function extractEuvdId(candidates                           )                     {
  for (const cand of candidates) {
    if (!cand) continue;
    const m = /\bEUVD-\d{4}-\d+\b/i.exec(cand);
    if (m) return m[0].toUpperCase();
  }
  return undefined;
}

function splitAliases(raw         )           {
  if (Array.isArray(raw)) {
    return raw.filter((x)              => typeof x === 'string' && x.trim().length > 0);
  }
  if (typeof raw === 'string') {
    return raw
      .split(/[\r\n,;\s]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}

function normalizeStringArray(raw         )           {
  if (!Array.isArray(raw)) return [];
  return Array.from(
    new Set(
      raw
        .filter((x)              => typeof x === 'string' && x.trim().length > 0)
        .map((x) => x.trim()),
    ),
  );
}

function normalizeAffectedRanges(raw         )                         {
  if (!Array.isArray(raw)) return [];
  const out                         = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const obj = entry                           ;
    const eco =
      typeof obj.ecosystem === 'string' ? normalizeEcosystemName(obj.ecosystem) : null;
    const name = typeof obj.name === 'string' ? obj.name.trim() : '';
    if (!eco || !name) continue;
    const range                       = {
      ecosystem: eco,
      name,
    };
    if (typeof obj.namespace === 'string' && obj.namespace.trim().length > 0) {
      range.namespace = obj.namespace.trim();
    }
    if (typeof obj.introduced === 'string' && obj.introduced.trim().length > 0) {
      range.introduced = obj.introduced.trim();
    }
    if (typeof obj.fixed === 'string' && obj.fixed.trim().length > 0) {
      range.fixed = obj.fixed.trim();
    }
    const rawLastAffected =
      typeof obj.lastAffected === 'string'
        ? obj.lastAffected
        : typeof obj.last_affected === 'string'
          ? obj.last_affected
          : '';
    if (rawLastAffected.trim().length > 0) {
      range.lastAffected = rawLastAffected.trim();
    }
    if (Array.isArray(obj.exactVersions)) {
      const exact = normalizeStringArray(obj.exactVersions);
      if (exact.length > 0) range.exactVersions = exact;
    }
    out.push(range);
  }
  return out;
}

function splitPackageName(
  ecosystem                  ,
  rawName        ,
)                                       {
  const trimmed = rawName.trim();
  if (ecosystem === 'npm' && trimmed.startsWith('@') && trimmed.includes('/')) {
    const idx = trimmed.indexOf('/');
    return {
      namespace: trimmed.slice(0, idx).toLowerCase(),
      name: trimmed.slice(idx + 1).toLowerCase(),
    };
  }
  if (ecosystem === 'npm') {
    return { name: trimmed.toLowerCase() };
  }
  if (ecosystem === 'pypi') {
    return { name: normalizePypiName(trimmed) };
  }
  if (ecosystem === 'maven' && trimmed.includes(':')) {
    const idx = trimmed.indexOf(':');
    return {
      namespace: trimmed.slice(0, idx),
      name: trimmed.slice(idx + 1),
    };
  }
  if (ecosystem === 'golang' && trimmed.includes('/')) {
    const idx = trimmed.lastIndexOf('/');
    return {
      namespace: trimmed.slice(0, idx),
      name: trimmed.slice(idx + 1),
    };
  }
  return { name: trimmed };
}

// ---------------------------------------------------------------------------
// Public Feed Normalizers
// ---------------------------------------------------------------------------

/**
 * Normalizes a CISA Known Exploited Vulnerabilities (KEV) JSON catalog payload.
 */
export function normalizeCisaKev(
  payload         ,
  purlEnrichment                                    ,
)                    {
  let list            = [];
  if (Array.isArray(payload)) {
    list = payload;
  } else if (payload && typeof payload === 'object') {
    const obj = payload                           ;
    if (Array.isArray(obj.vulnerabilities)) {
      list = obj.vulnerabilities;
    }
  }

  const items                    = [];
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const entry = raw                           ;
    const rawCve =
      typeof entry.cveID === 'string'
        ? entry.cveID
        : typeof entry.cveId === 'string'
          ? entry.cveId
          : typeof entry.id === 'string'
            ? entry.id
            : '';
    const cveId = extractCveId([rawCve]) ?? rawCve.trim().toUpperCase();
    if (!cveId) continue;

    const enrichment = purlEnrichment?.[cveId];
    const purls = Array.from(
      new Set([...normalizeStringArray(entry.purls), ...(enrichment?.purls ?? [])]),
    );
    const affectedRanges = [
      ...normalizeAffectedRanges(entry.affectedRanges),
      ...(enrichment?.affectedRanges ?? []),
    ];

    const notesText = typeof entry.notes === 'string' ? entry.notes : '';
    const refUrls = Array.from(
      new Set([
        `https://nvd.nist.gov/vuln/detail/${cveId}`,
        ...extractUrlsFromText(notesText),
        ...normalizeStringArray(entry.references),
      ]),
    );

    const vulnName = typeof entry.vulnerabilityName === 'string' ? entry.vulnerabilityName.trim() : '';
    const shortDesc = typeof entry.shortDescription === 'string' ? entry.shortDescription.trim() : '';
    const summary =
      shortDesc || vulnName || `${String(entry.vendorProject ?? '')} ${String(entry.product ?? '')}`.trim() || cveId;

    const dateAdded =
      typeof entry.dateAdded === 'string' && entry.dateAdded.trim().length > 0
        ? entry.dateAdded.trim()
        : new Date().toISOString().slice(0, 10);

    const item                  = {
      id: cveId,
      cveId,
      source: 'cisa_kev',
      purls,
      activelyExploited: true,
      dateAdded,
      summary,
      references: refUrls,
      rawHash: sha256Hex(canonicalJson(entry)),
    };
    if (affectedRanges.length > 0) {
      item.affectedRanges = affectedRanges;
    }
    if (typeof entry.dueDate === 'string' && entry.dueDate.trim().length > 0) {
      item.dueDate = entry.dueDate.trim();
    }
    items.push(item);
  }

  return items;
}

function normalizeIsoDateString(raw         )                     {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return trimmed;
  // Normalize ENISA human-readable dates like "Nov 17, 2026, 11:11:10 AM" or ISO timestamps to YYYY-MM-DD (UTC)
  const hasExplicitTz = /(?:Z|GMT|UTC|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const candidates = [
    hasExplicitTz ? trimmed : `${trimmed} UTC`,
    trimmed.replace(/,\s+(\d{1,2}:)/, ' $1') + (hasExplicitTz ? '' : ' UTC'),
    trimmed,
  ];
  for (const candidate of candidates) {
    const parsed = Date.parse(candidate);
    if (!Number.isNaN(parsed)) {
      return new Date(parsed).toISOString().slice(0, 10);
    }
  }
  return trimmed;
}

/**
 * Normalizes an ENISA European Vulnerability Database (EUVD) JSON payload.
 */
export function normalizeEnisaEuvd(payload         )                    {
  let list            = [];
  if (Array.isArray(payload)) {
    list = payload;
  } else if (payload && typeof payload === 'object') {
    const obj = payload                           ;
    if (Array.isArray(obj.items)) list = obj.items;
    else if (Array.isArray(obj.vulnerabilities)) list = obj.vulnerabilities;
    else if (Array.isArray(obj.data)) list = obj.data;
    else if (typeof obj.id === 'string') list = [obj];
  }

  const items                    = [];
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const entry = raw                           ;
    const rawId = typeof entry.id === 'string' ? entry.id.trim() : '';
    const aliases = splitAliases(entry.aliases);
    const euvdId =
      extractEuvdId([
        typeof entry.euvdId === 'string' ? entry.euvdId : undefined,
        rawId,
        ...aliases,
      ]) ?? (rawId.toUpperCase().startsWith('EUVD-') ? rawId.toUpperCase() : undefined);
    const cveId = extractCveId([
      typeof entry.cveId === 'string' ? entry.cveId : undefined,
      rawId,
      ...aliases,
    ]);

    const id = euvdId ?? cveId ?? rawId;
    if (!id) continue;

    const purls = normalizeStringArray(entry.purls);
    const affectedRanges = normalizeAffectedRanges(entry.affectedRanges);

    // Also parse optional enisaIdProduct array if it carries purls
    if (Array.isArray(entry.enisaIdProduct)) {
      for (const prod of entry.enisaIdProduct) {
        if (!prod || typeof prod !== 'object') continue;
        const pObj = prod                           ;
        if (typeof pObj.purl === 'string' && pObj.purl.startsWith('pkg:')) {
          purls.push(pObj.purl.trim());
        }
      }
    }

    const rawRefs = entry.references;
    const references = Array.from(
      new Set([
        ...(typeof rawRefs === 'string' ? extractUrlsFromText(rawRefs) : normalizeStringArray(rawRefs)),
        ...(euvdId ? [`https://euvd.enisa.europa.eu/vulnerability/${euvdId}`] : []),
      ]),
    );

    const summary =
      (typeof entry.description === 'string' && entry.description.trim()) ||
      (typeof entry.summary === 'string' && entry.summary.trim()) ||
      id;

    const dateAdded =
      normalizeIsoDateString(entry.exploitedSince) ??
      normalizeIsoDateString(entry.datePublished) ??
      normalizeIsoDateString(entry.dateUpdated) ??
      normalizeIsoDateString(entry.dateAdded) ??
      new Date().toISOString().slice(0, 10);

    const activelyExploited =
      typeof entry.activelyExploited === 'boolean'
        ? entry.activelyExploited
        : typeof entry.exploited === 'boolean'
          ? entry.exploited
          : true;

    const item                  = {
      id,
      source: 'enisa_euvd',
      purls: Array.from(new Set(purls)),
      activelyExploited,
      dateAdded,
      summary,
      references,
      rawHash: sha256Hex(canonicalJson(entry)),
    };
    if (cveId) item.cveId = cveId;
    if (euvdId) item.euvdId = euvdId;
    if (affectedRanges.length > 0) item.affectedRanges = affectedRanges;
    items.push(item);
  }

  return items;
}

/**
 * Normalizes OSV / GitHub Security Advisory (GHSA) records.
 */
export function normalizeOsvAdvisories(
  payload         ,
  defaultSource                 = 'osv',
)                    {
  let list            = [];
  if (Array.isArray(payload)) {
    list = payload;
  } else if (payload && typeof payload === 'object') {
    const obj = payload                           ;
    if (Array.isArray(obj.vulns)) list = obj.vulns;
    else if (Array.isArray(obj.advisories)) list = obj.advisories;
    else if (typeof obj.id === 'string') list = [obj];
  }

  const items                    = [];
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const entry = raw                           ;
    const id = typeof entry.id === 'string' ? entry.id.trim() : '';
    if (!id) continue;

    const aliases = splitAliases(entry.aliases);
    const cveId = extractCveId([id, ...aliases]);
    const euvdId = extractEuvdId([id, ...aliases]);
    const source                = id.toUpperCase().startsWith('GHSA-') ? 'ghsa' : defaultSource;

    const purls = new Set        ();
    const affectedRanges                         = [];

    if (Array.isArray(entry.affected)) {
      for (const affRaw of entry.affected) {
        if (!affRaw || typeof affRaw !== 'object') continue;
        const aff = affRaw                           ;
        const pkg =
          aff.package && typeof aff.package === 'object'
            ? (aff.package                           )
            : null;
        if (!pkg) continue;

        const rawEco = typeof pkg.ecosystem === 'string' ? pkg.ecosystem : '';
        const rawName = typeof pkg.name === 'string' ? pkg.name : '';
        if (!rawName) continue;

        const eco = normalizeEcosystemName(rawEco);
        if (!eco) {
          const lowerEco = rawEco.trim().toLowerCase();
          const extraSoftwareEco =
            lowerEco === 'rubygems' || lowerEco === 'gem' || lowerEco === 'ruby'
              ? 'gem'
              : lowerEco === 'nuget' || lowerEco === 'dotnet' || lowerEco === '.net'
                ? 'nuget'
                : null;
          if (!extraSoftwareEco) continue;

          const cleanPkgName = rawName.trim();
          const versions = normalizeStringArray(aff.versions);
          if (versions.length > 0) {
            for (const v of versions) {
              purls.add(
                `pkg:${extraSoftwareEco}/${encodeURIComponent(cleanPkgName)}@${encodeURIComponent(v.trim())}`,
              );
            }
          } else {
            purls.add(`pkg:${extraSoftwareEco}/${encodeURIComponent(cleanPkgName)}`);
          }
          continue;
        }

        const { namespace, name } = splitPackageName(eco, rawName);

        // Exact versions list -> canonical PURLs + exactVersions range
        const versions = normalizeStringArray(aff.versions);
        for (const v of versions) {
          purls.add(buildPurl(eco, name, v, namespace));
        }
        if (versions.length > 0) {
          affectedRanges.push({
            ecosystem: eco,
            name,
            ...(namespace ? { namespace } : {}),
            exactVersions: versions,
          });
        }

        // Semver / ecosystem event ranges (skip GIT commit-SHA ranges)
        if (Array.isArray(aff.ranges)) {
          for (const rangeRaw of aff.ranges) {
            if (!rangeRaw || typeof rangeRaw !== 'object') continue;
            const rangeObj = rangeRaw                           ;
            if (typeof rangeObj.type === 'string' && rangeObj.type.trim().toUpperCase() === 'GIT') {
              continue;
            }
            if (!Array.isArray(rangeObj.events)) continue;

            let currentIntroduced                    ;
            for (const evRaw of rangeObj.events) {
              if (!evRaw || typeof evRaw !== 'object') continue;
              const ev = evRaw                           ;
              if (typeof ev.introduced === 'string') {
                if (currentIntroduced !== undefined) {
                  affectedRanges.push({
                    ecosystem: eco,
                    name,
                    ...(namespace ? { namespace } : {}),
                    introduced: currentIntroduced,
                  });
                }
                currentIntroduced = ev.introduced;
              } else if (typeof ev.fixed === 'string') {
                affectedRanges.push({
                  ecosystem: eco,
                  name,
                  ...(namespace ? { namespace } : {}),
                  introduced: currentIntroduced ?? '0',
                  fixed: ev.fixed,
                });
                currentIntroduced = undefined;
              } else if (typeof ev.last_affected === 'string') {
                affectedRanges.push({
                  ecosystem: eco,
                  name,
                  ...(namespace ? { namespace } : {}),
                  introduced: currentIntroduced ?? '0',
                  lastAffected: ev.last_affected,
                });
                currentIntroduced = undefined;
              }
            }
            if (currentIntroduced !== undefined) {
              affectedRanges.push({
                ecosystem: eco,
                name,
                ...(namespace ? { namespace } : {}),
                introduced: currentIntroduced,
              });
            }
          }
        }
      }
    }

    const references           = [];
    if (Array.isArray(entry.references)) {
      for (const ref of entry.references) {
        if (typeof ref === 'string') {
          references.push(ref);
        } else if (ref && typeof ref === 'object' && typeof (ref                           ).url === 'string') {
          references.push((ref                           ).url          );
        }
      }
    }

    const dbSpec =
      entry.database_specific && typeof entry.database_specific === 'object'
        ? (entry.database_specific                           )
        : {};
    const activelyExploited =
      entry.activelyExploited === true ||
      dbSpec.actively_exploited === true ||
      dbSpec.cisa_kev === true ||
      dbSpec.kev === true;

    const summary =
      (typeof entry.summary === 'string' && entry.summary.trim()) ||
      (typeof entry.details === 'string' && entry.details.trim().slice(0, 280)) ||
      id;

    const dateAdded =
      (typeof entry.published === 'string' && entry.published.trim()) ||
      (typeof entry.modified === 'string' && entry.modified.trim()) ||
      new Date().toISOString();

    const item                  = {
      id,
      source,
      purls: Array.from(purls).sort(),
      activelyExploited,
      dateAdded,
      summary,
      references: Array.from(new Set(references)),
      rawHash: sha256Hex(canonicalJson(entry)),
    };
    if (cveId) item.cveId = cveId;
    if (euvdId) item.euvdId = euvdId;
    if (affectedRanges.length > 0) item.affectedRanges = affectedRanges;
    items.push(item);
  }

  return items;
}

// ---------------------------------------------------------------------------
// Deterministic Exploit Matcher & .cra-vex.json Suppression Engine
// ---------------------------------------------------------------------------

                                   
                 
                 
                  
                   
                              
                     
                                         
                             
                  
                          
 

function correlateFeedItems(feedItems                   )                            {
  const groups = new Set                         ();
  const keyToGroup = new Map                                 ();

  for (const item of feedItems) {
    const keys = [item.cveId, item.euvdId, item.id]
      .filter((k)              => typeof k === 'string' && k.trim().length > 0)
      .map((k) => k.trim().toUpperCase());

    const matchedGroups                            = [];
    for (const k of keys) {
      const found = keyToGroup.get(k);
      if (found && !matchedGroups.includes(found)) {
        matchedGroups.push(found);
      }
    }

    let group = matchedGroups[0];
    if (!group) {
      group = {
        vulnId: item.cveId ?? item.euvdId ?? item.id,
        cveId: item.cveId,
        euvdId: item.euvdId,
        ids: new Set        (),
        sources: new Set               (),
        purls: new Set        (),
        affectedRanges: [],
        activelyExploited: false,
        summary: item.summary,
        references: new Set        (),
      };
      groups.add(group);
    } else if (matchedGroups.length > 1) {
      // Transitive merge: absorb all secondary groups into the primary group
      for (let i = 1; i < matchedGroups.length; i++) {
        const other = matchedGroups[i];
        if (!other || other === group) continue;
        if (other.cveId && !group.cveId) {
          group.cveId = other.cveId;
          group.vulnId = other.cveId;
        }
        if (other.euvdId && !group.euvdId) {
          group.euvdId = other.euvdId;
        }
        for (const otherId of other.ids) {
          group.ids.add(otherId);
          keyToGroup.set(otherId, group);
        }
        for (const src of other.sources) group.sources.add(src);
        for (const p of other.purls) group.purls.add(p);
        group.affectedRanges.push(...other.affectedRanges);
        if (other.activelyExploited) group.activelyExploited = true;
        if (!group.summary && other.summary) group.summary = other.summary;
        for (const ref of other.references) group.references.add(ref);
        groups.delete(other);
      }
    }

    if (item.cveId && !group.cveId) {
      group.cveId = item.cveId;
      group.vulnId = item.cveId;
    }
    if (item.euvdId && !group.euvdId) {
      group.euvdId = item.euvdId;
    }
    for (const k of keys) {
      group.ids.add(k);
      keyToGroup.set(k, group);
    }
    group.sources.add(item.source);
    for (const p of item.purls) group.purls.add(p);
    if (item.affectedRanges) group.affectedRanges.push(...item.affectedRanges);
    if (item.activelyExploited) group.activelyExploited = true;
    if (!group.summary && item.summary) group.summary = item.summary;
    for (const ref of item.references) group.references.add(ref);
  }

  return Array.from(groups);
}

function normalizePurlForComparison(purl        )         {
  const parsed = parsePurl(purl);
  if (!parsed || !parsed.version) return purl.trim().toLowerCase();
  const normVersion =
    parsed.ecosystem === 'golang' ? normalizeVersionToken(parsed.version) : parsed.version;
  return buildPurl(parsed.ecosystem, parsed.name, normVersion, parsed.namespace).toLowerCase();
}

function componentMatchesRange(comp               , range                      )          {
  if (comp.ecosystem !== range.ecosystem) return false;

  const compName = comp.ecosystem === 'pypi' ? normalizePypiName(comp.name) : comp.name.toLowerCase();
  const rangeParts = splitPackageName(range.ecosystem, range.name);
  const rangeName =
    range.ecosystem === 'pypi' ? normalizePypiName(rangeParts.name) : rangeParts.name.toLowerCase();
  const rangeNs = (range.namespace ?? rangeParts.namespace)?.toLowerCase();
  const compNs = comp.namespace?.toLowerCase();

  if (compName !== rangeName) return false;
  if (rangeNs !== undefined && compNs !== rangeNs) return false;
  if (rangeNs === undefined && compNs !== undefined && comp.ecosystem !== 'golang') return false;

  return isVersionInRange(comp.version, range);
}

function findMatchingSuppression(
  vuln                         ,
  matchedComponents                 ,
  suppressions                  ,
  nowMs        ,
)                             {
  for (const sup of suppressions) {
    const supId = sup.vulnerabilityId.trim().toUpperCase();
    if (!vuln.ids.has(supId)) continue;

    // Check expiration
    if (sup.expiresAt) {
      const expMs = Date.parse(sup.expiresAt);
      if (!Number.isNaN(expMs) && expMs <= nowMs) {
        continue;
      }
    }

    // If suppression omits purl, it applies to the entire vulnerability in this repo
    if (!sup.purl || sup.purl.trim().length === 0) {
      return sup;
    }

    const supPurlRaw = sup.purl.trim().toLowerCase();
    const supPurlNorm = normalizePurlForComparison(sup.purl);
    const supParsed = parsePurl(sup.purl);

    // Every matched component must be covered by the suppression purl (exact or versionless)
    const allCovered = matchedComponents.every((comp) => {
      const compNorm = normalizePurlForComparison(comp.purl);
      if (compNorm === supPurlNorm || comp.purl.toLowerCase() === supPurlRaw) return true;

      if (supParsed) {
        const compParsed = parsePurl(comp.purl);
        if (compParsed) {
          if (compParsed.ecosystem !== supParsed.ecosystem) return false;
          const compNs = (compParsed.namespace ?? '').toLowerCase();
          const supNs = (supParsed.namespace ?? '').toLowerCase();
          if (compNs !== supNs) return false;
          const compName =
            compParsed.ecosystem === 'pypi'
              ? normalizePypiName(compParsed.name)
              : compParsed.name.toLowerCase();
          const supName =
            supParsed.ecosystem === 'pypi'
              ? normalizePypiName(supParsed.name)
              : supParsed.name.toLowerCase();
          if (compName !== supName) return false;
          // Versionless suppression PURL matches any version of the package (including scoped npm)
          if (!supParsed.version) return true;
          if (!compParsed.version) return false;
          const compVer =
            compParsed.ecosystem === 'golang'
              ? normalizeVersionToken(compParsed.version)
              : compParsed.version;
          const supVer =
            supParsed.ecosystem === 'golang'
              ? normalizeVersionToken(supParsed.version)
              : supParsed.version;
          return compVer.toLowerCase() === supVer.toLowerCase();
        }
      }

      // Fallback versionless prefix match when PURL couldn't be parsed
      if (!supPurlRaw.includes('@') && compNorm.startsWith(`${supPurlRaw}@`)) return true;
      return false;
    });

    if (allCovered) {
      return sup;
    }
  }
  return undefined;
}

/**
 * Deterministically matches production PURL components against normalized exploit feed items
 * (correlating CISA KEV + ENISA EUVD + OSV/GHSA) and applies `.cra-vex.json` suppressions.
 */
export function matchExploits(
  components                 ,
  feedItems                   ,
  suppressions                   = [],
  options                       ,
)                 {
  const includeNonExploited = options?.includeNonExploited ?? false;
  const includeDev = options?.includeDev ?? false;
  const nowMs =
    options?.now instanceof Date
      ? options.now.getTime()
      : typeof options?.now === 'string'
        ? Date.parse(options.now)
        : Date.now();

  const eligibleComponents = includeDev
    ? components
    : components.filter((c) => c.scope !== 'dev');

  const correlated = correlateFeedItems(feedItems);
  const matches                 = [];

  for (const vuln of correlated) {
    if (!includeNonExploited && !vuln.activelyExploited) continue;

    const normalizedFeedPurls = new Set        ();
    for (const p of vuln.purls) {
      normalizedFeedPurls.add(normalizePurlForComparison(p));
    }

    const matchedMap = new Map                       ();
    for (const comp of eligibleComponents) {
      const compNormPurl = normalizePurlForComparison(comp.purl);
      if (normalizedFeedPurls.has(compNormPurl)) {
        matchedMap.set(comp.purl, comp);
        continue;
      }
      for (const range of vuln.affectedRanges) {
        if (componentMatchesRange(comp, range)) {
          matchedMap.set(comp.purl, comp);
          break;
        }
      }
    }

    if (matchedMap.size === 0) continue;

    const matchedComponents = Array.from(matchedMap.values()).sort((a, b) =>
      a.purl.localeCompare(b.purl),
    );
    const suppression = findMatchingSuppression(vuln, matchedComponents, suppressions, nowMs);

    const match               = {
      vulnId: vuln.vulnId,
      sources: Array.from(vuln.sources).sort(),
      matchedComponents,
      summary: vuln.summary,
      references: Array.from(vuln.references).sort(),
      suppressed: suppression !== undefined,
    };
    if (vuln.cveId) match.cveId = vuln.cveId;
    if (vuln.euvdId) match.euvdId = vuln.euvdId;
    if (suppression) match.suppression = suppression;

    matches.push(match);
  }

  return matches.sort((a, b) => a.vulnId.localeCompare(b.vulnId));
}

// ---------------------------------------------------------------------------
// 4-State Triage Machine (EU CRA Article 14 Guardrail)
// ---------------------------------------------------------------------------

const TRIAGE_SLA_HOURS = 4;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

                                      
                                
                     
                                                                                   
                         
                                                                                           
                                 
                       
                     
                                  
                               
                                                                     
                             
                                                                     
                                     
                                                                     
                            
 

function purlCoversComponents(
  specPurl        ,
  components                 ,
  mode                   = 'every',
)          {
  if (components.length === 0) return true;
  const specRaw = specPurl.trim().toLowerCase();
  const specNorm = normalizePurlForComparison(specPurl);
  const specParsed = parsePurl(specPurl);

  const matchesComponent = (comp               )          => {
    const compNorm = normalizePurlForComparison(comp.purl);
    if (compNorm === specNorm || comp.purl.toLowerCase() === specRaw) return true;
    if (specParsed) {
      const compParsed = parsePurl(comp.purl);
      if (compParsed) {
        if (compParsed.ecosystem !== specParsed.ecosystem) return false;
        if ((compParsed.namespace ?? '').toLowerCase() !== (specParsed.namespace ?? '').toLowerCase()) {
          return false;
        }
        const compName =
          compParsed.ecosystem === 'pypi'
            ? normalizePypiName(compParsed.name)
            : compParsed.name.toLowerCase();
        const specName =
          specParsed.ecosystem === 'pypi'
            ? normalizePypiName(specParsed.name)
            : specParsed.name.toLowerCase();
        if (compName !== specName) return false;
        if (!specParsed.version) return true;
        if (!compParsed.version) return false;
        const cv =
          compParsed.ecosystem === 'golang'
            ? normalizeVersionToken(compParsed.version)
            : compParsed.version;
        const sv =
          specParsed.ecosystem === 'golang'
            ? normalizeVersionToken(specParsed.version)
            : specParsed.version;
        return cv.toLowerCase() === sv.toLowerCase();
      }
    }
    return false;
  };

  return mode === 'some'
    ? components.some(matchesComponent)
    : components.every(matchesComponent);
}

function matchVulnIds(match              )              {
  const ids = new Set        ();
  if (match.vulnId) ids.add(match.vulnId.trim().toUpperCase());
  if (match.cveId) ids.add(match.cveId.trim().toUpperCase());
  if (match.euvdId) ids.add(match.euvdId.trim().toUpperCase());
  return ids;
}

/**
 * Evaluates an exploit match through the CRA-Switch v2 4-State Triage Machine:
 * - Raw lockfile/SBOM match ALWAYS resolves to `triage_required` (4h internal Triage SLA,
 *   NO statutory 24h ENISA clock started).
 * - Only an explicit `triageEvents` record with `determination === 'confirmed_exploited'`
 *   transitions to `confirmed_exploited` and starts the 24h/72h/14d statutory clock from
 *   `statutoryClockStartedAt || triagedAt`.
 * - Active non-expired `.cra-vex.json` suppression OR `determination === 'not_affected'`
 *   resolves to `not_affected`.
 */
export function resolveAlertTriageState(
  match              ,
  suppressions                   = [],
  triageEvents                      = [],
  nowIso         ,
)                      {
  const nowStr = nowIso && !Number.isNaN(Date.parse(nowIso)) ? nowIso : new Date().toISOString();
  const nowMs = Date.parse(nowStr);
  const vulnIds = matchVulnIds(match);

  // Locate latest applicable triageEvent for this vulnerability/components
  const matchingEvents = triageEvents.filter((ev) => {
    if (!vulnIds.has(ev.vulnerabilityId.trim().toUpperCase())) return false;
    if (ev.purl && ev.purl.trim().length > 0) {
      // Confirming active exploitation on ANY matched component version triggers the statutory clock,
      // while marking `not_affected` still requires covering ALL matched component versions.
      const matchMode = ev.determination === 'confirmed_exploited' ? 'some' : 'every';
      return purlCoversComponents(ev.purl, match.matchedComponents, matchMode);
    }
    return true;
  });
  matchingEvents.sort((a, b) => Date.parse(a.triagedAt) - Date.parse(b.triagedAt));
  const latestEvent = matchingEvents[matchingEvents.length - 1];

  // Locate active non-expired suppression
  let activeSuppression                             = match.suppressed ? match.suppression : undefined;
  if (activeSuppression?.expiresAt) {
    const expMs = Date.parse(activeSuppression.expiresAt);
    if (!Number.isNaN(expMs) && expMs <= nowMs) {
      activeSuppression = undefined;
    }
  }
  if (!activeSuppression) {
    for (const sup of suppressions) {
      if (!vulnIds.has(sup.vulnerabilityId.trim().toUpperCase())) continue;
      if (sup.expiresAt) {
        const expMs = Date.parse(sup.expiresAt);
        if (!Number.isNaN(expMs) && expMs <= nowMs) continue;
      }
      if (sup.purl && sup.purl.trim().length > 0) {
        if (!purlCoversComponents(sup.purl, match.matchedComponents)) continue;
      }
      activeSuppression = sup;
      break;
    }
  }

  const detectedAt =
    latestEvent?.detectedAt && !Number.isNaN(Date.parse(latestEvent.detectedAt))
      ? latestEvent.detectedAt
      : nowStr;
  const detectedMs = Date.parse(detectedAt);
  const triageSlaDueAt = new Date(detectedMs + TRIAGE_SLA_HOURS * HOUR_MS).toISOString();

  // Precedence 1: Explicit human confirmation of active exploitation in shipped product
  if (latestEvent && latestEvent.determination === 'confirmed_exploited') {
    const confirmedAt = latestEvent.statutoryClockStartedAt ?? latestEvent.triagedAt;
    const confirmedMs = Date.parse(confirmedAt);
    const safeConfirmedMs = Number.isNaN(confirmedMs) ? nowMs : confirmedMs;
    const safeConfirmedIso = new Date(safeConfirmedMs).toISOString();
    return {
      triageState: 'confirmed_exploited',
      detectedAt,
      triageSlaDueAt,
      statutoryClockStarted: true,
      confirmedAt: safeConfirmedIso,
      triagedBy: latestEvent.triagedBy,
      triageEvent: latestEvent,
      earlyWarningDueAt: new Date(safeConfirmedMs + 24 * HOUR_MS).toISOString(),
      detailedNotificationDueAt: new Date(safeConfirmedMs + 72 * HOUR_MS).toISOString(),
      finalReportDueAt: new Date(safeConfirmedMs + 14 * DAY_MS).toISOString(),
    };
  }

  // Precedence 2: Active VEX suppression or explicit `not_affected` triage determination
  if (activeSuppression || latestEvent?.determination === 'not_affected') {
    return {
      triageState: 'not_affected',
      detectedAt,
      triageSlaDueAt,
      statutoryClockStarted: false,
      ...(latestEvent?.triagedBy ? { triagedBy: latestEvent.triagedBy } : {}),
      ...(latestEvent ? { triageEvent: latestEvent } : {}),
      ...(activeSuppression ? { suppression: activeSuppression } : {}),
    };
  }

  // Default (CRITICAL GUARDRAIL): Raw match or watchlist -> `triage_required`, NO statutory clock
  return {
    triageState: 'triage_required',
    detectedAt,
    triageSlaDueAt,
    statutoryClockStarted: false,
    ...(latestEvent?.triagedBy ? { triagedBy: latestEvent.triagedBy } : {}),
    ...(latestEvent ? { triageEvent: latestEvent } : {}),
  };
}

/**
 * Derives the repository's 4-state posture level:
 * `confirmed_exploited` > `triage_required` > `not_affected` (>=1 suppression) > `clean` > `unscanned`.
 */
export function deriveRepoStatusLevel(
  openAlerts                                                                    ,
  suppressionCount        ,
  hasRelease         ,
)                  {
  if (!hasRelease) {
    return 'unscanned';
  }

  const activeAlerts = openAlerts.filter(
    (a) => a.status === undefined || a.status === 'open',
  );

  let hasConfirmed = false;
  let hasTriageRequired = false;
  let hasNotAffectedAlert = false;

  for (const alert of activeAlerts) {
    if (alert.triageState === 'confirmed_exploited') {
      hasConfirmed = true;
    } else if (alert.triageState === 'not_affected') {
      hasNotAffectedAlert = true;
    } else {
      // Raw/unconfirmed alerts default to `triage_required`, never `confirmed_exploited`
      hasTriageRequired = true;
    }
  }

  if (hasConfirmed) return 'confirmed_exploited';
  if (hasTriageRequired) return 'triage_required';
  if (suppressionCount >= 1 || hasNotAffectedAlert) return 'not_affected';
  return 'clean';
}
