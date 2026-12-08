/**
 * Pure TypeScript lockfile & CycloneDX SBOM parsers with PURL normalization.
 * Supports: package-lock.json (v1/v2/v3), pnpm-lock.yaml (v6/v9), Cargo.lock,
 * go.sum, requirements.txt, poetry.lock, pom.xml, and cyclonedx.json.
 * Enforces SCAN_LIMITS (maxLockfileBytes, maxLockfilesPerRepo).
 */

import { SCAN_LIMITS } from './types.js';
             
                  
                
               
                   
                
                    
import { utf8ToBytes } from './crypto-utils.js';

                                                                                 

                                        
               
                              
                  
 

                             
                              
                     
               
                   
 

                                   
                              
                         
                         
                                                 
 

const SCOPE_PRIORITY                                  = {
  prod: 3,
  optional: 2,
  unknown: 1,
  dev: 0,
};

/**
 * Normalizes a PyPI package name per PEP 503 (lowercase, runs of [-_.] -> '-').
 */
export function normalizePypiName(name        )         {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

/**
 * Builds a canonical Package URL (PURL).
 */
export function buildPurl(
  ecosystem                  ,
  name        ,
  version        ,
  namespace         ,
)         {
  const cleanVersion = version.trim();
  let normNs = namespace?.trim();
  let normName = name.trim();

  if (ecosystem === 'npm') {
    if (!normNs && normName.startsWith('@') && normName.includes('/')) {
      const slashIdx = normName.indexOf('/');
      normNs = normName.slice(0, slashIdx);
      normName = normName.slice(slashIdx + 1);
    }
    normName = normName.toLowerCase();
    if (normNs) {
      normNs = normNs.toLowerCase();
      const encodedNs = normNs.startsWith('@')
        ? `%40${encodeURIComponent(normNs.slice(1))}`
        : encodeURIComponent(normNs);
      return `pkg:npm/${encodedNs}/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
    }
    return `pkg:npm/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
  }

  if (ecosystem === 'pypi') {
    normName = normalizePypiName(normName);
    return `pkg:pypi/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
  }

  if (ecosystem === 'cargo') {
    return `pkg:cargo/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
  }

  if (ecosystem === 'maven') {
    if (!normNs && normName.includes(':')) {
      const colonIdx = normName.indexOf(':');
      normNs = normName.slice(0, colonIdx);
      normName = normName.slice(colonIdx + 1);
    }
    if (normNs) {
      return `pkg:maven/${encodeURIComponent(normNs)}/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
    }
    return `pkg:maven/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
  }

  // golang: preserve slash-delimited namespace path segments
  if (!normNs && normName.includes('/')) {
    const lastSlash = normName.lastIndexOf('/');
    normNs = normName.slice(0, lastSlash);
    normName = normName.slice(lastSlash + 1);
  }
  if (normNs) {
    const encodedNs = normNs
      .split('/')
      .map((seg) => encodeURIComponent(seg))
      .join('/');
    return `pkg:golang/${encodedNs}/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
  }
  return `pkg:golang/${encodeURIComponent(normName)}@${encodeURIComponent(cleanVersion)}`;
}

function safeDecodeUriComponent(segment        )                {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

/**
 * Parses a canonical PURL string into its structured fields.
 */
export function parsePurl(purl        )                    {
  const trimmed = purl.trim();
  if (!trimmed.startsWith('pkg:')) return null;
  const withoutScheme = trimmed.slice(4);
  // Strip qualifiers (?...) and subpath (#...)
  const beforeSubpath = withoutScheme.split('#')[0] ?? '';
  const beforeQualifiers = beforeSubpath.split('?')[0] ?? '';
  const firstSlash = beforeQualifiers.indexOf('/');
  if (firstSlash === -1) return null;

  const rawType = beforeQualifiers.slice(0, firstSlash).toLowerCase();
  const ecosystem = normalizeEcosystemName(rawType);
  if (!ecosystem) return null;

  const rest = beforeQualifiers.slice(firstSlash + 1);
  const lastSlash = rest.lastIndexOf('/');
  const atIdx = rest.lastIndexOf('@');
  // Treat `@` as a version delimiter only when it appears after the last `/`
  // so versionless scoped npm PURLs like `pkg:npm/@scope/pkg` parse cleanly.
  const hasVersion = atIdx > lastSlash && atIdx !== -1;
  const pathPart = hasVersion ? rest.slice(0, atIdx) : rest;
  const rawVersion = hasVersion ? rest.slice(atIdx + 1) : undefined;
  const version = rawVersion !== undefined ? safeDecodeUriComponent(rawVersion) : undefined;
  if (rawVersion !== undefined && version === null) return null;

  if (!pathPart) return null;

  const decodedSegments           = [];
  for (const seg of pathPart.split('/')) {
    const decoded = safeDecodeUriComponent(seg);
    if (decoded === null) return null;
    decodedSegments.push(decoded);
  }

  if (decodedSegments.length === 1) {
    const rawName = decodedSegments[0] ?? '';
    if (!rawName) return null;
    const name =
      ecosystem === 'pypi'
        ? normalizePypiName(rawName)
        : ecosystem === 'npm'
          ? rawName.toLowerCase()
          : rawName;
    return {
      ecosystem,
      name,
      version: version ?? undefined,
    };
  }

  const rawName = decodedSegments[decodedSegments.length - 1] ?? '';
  const rawNs = decodedSegments.slice(0, -1).join('/');
  if (!rawName) return null;
  const name =
    ecosystem === 'pypi'
      ? normalizePypiName(rawName)
      : ecosystem === 'npm'
        ? rawName.toLowerCase()
        : rawName;
  const namespace = ecosystem === 'npm' ? rawNs.toLowerCase() : rawNs;
  return {
    ecosystem,
    namespace,
    name,
    version: version ?? undefined,
  };
}

export function normalizeEcosystemName(raw        )                          {
  const lower = raw.trim().toLowerCase();
  if (lower === 'npm') return 'npm';
  if (lower === 'cargo' || lower === 'crates.io' || lower === 'rust') return 'cargo';
  if (lower === 'golang' || lower === 'go') return 'golang';
  if (lower === 'pypi' || lower === 'python' || lower === 'pip') return 'pypi';
  if (lower === 'maven' || lower === 'java') return 'maven';
  return null;
}

/**
 * Detects supported lockfile or CycloneDX SBOM kind from a file path.
 */
export function detectLockfileKind(filePath        )                              {
  const normalized = filePath.replace(/\\/g, '/').trim();
  const baseName = normalized.slice(normalized.lastIndexOf('/') + 1);
  const lowerBase = baseName.toLowerCase();

  if (lowerBase === 'package-lock.json' || lowerBase === 'npm-shrinkwrap.json') {
    return 'package-lock.json';
  }
  if (lowerBase === 'pnpm-lock.yaml') {
    return 'pnpm-lock.yaml';
  }
  if (lowerBase === 'cargo.lock') {
    return 'Cargo.lock';
  }
  if (lowerBase === 'go.sum') {
    return 'go.sum';
  }
  if (
    lowerBase === 'requirements.txt' ||
    (lowerBase.startsWith('requirements') && lowerBase.endsWith('.txt'))
  ) {
    return 'requirements.txt';
  }
  if (lowerBase === 'poetry.lock') {
    return 'poetry.lock';
  }
  if (lowerBase === 'pom.xml') {
    return 'pom.xml';
  }
  if (
    lowerBase === 'cyclonedx.json' ||
    lowerBase === 'bom.json' ||
    lowerBase === 'sbom.cdx.json' ||
    lowerBase.endsWith('.cdx.json') ||
    lowerBase.endsWith('cyclonedx.json')
  ) {
    return 'cyclonedx.json';
  }
  if (
    lowerBase === 'spdx.json' ||
    lowerBase.endsWith('.spdx.json') ||
    lowerBase.endsWith('spdx.json')
  ) {
    return 'spdx.json';
  }
  return null;
}

/**
 * Deduplicates components by canonical PURL, retaining the highest-priority
 * dependency scope (`prod > optional > unknown > dev`), and sorts deterministically.
 */
export function deduplicateComponents(components                 )                  {
  const map = new Map                       ();
  for (const comp of components) {
    const existing = map.get(comp.purl);
    if (!existing) {
      map.set(comp.purl, comp);
    } else if (SCOPE_PRIORITY[comp.scope] > SCOPE_PRIORITY[existing.scope]) {
      map.set(comp.purl, comp);
    }
  }
  return Array.from(map.values()).sort((a, b) => a.purl.localeCompare(b.purl));
}

function makeComponent(
  ecosystem                  ,
  name        ,
  version        ,
  scope                 ,
  sourceFile        ,
  namespace         ,
)                {
  let finalNs = namespace?.trim() || undefined;
  let finalName = name.trim();

  if (ecosystem === 'npm' && !finalNs && finalName.startsWith('@') && finalName.includes('/')) {
    const idx = finalName.indexOf('/');
    finalNs = finalName.slice(0, idx).toLowerCase();
    finalName = finalName.slice(idx + 1).toLowerCase();
  } else if (ecosystem === 'npm') {
    finalName = finalName.toLowerCase();
    if (finalNs) finalNs = finalNs.toLowerCase();
  } else if (ecosystem === 'pypi') {
    finalName = normalizePypiName(finalName);
  } else if (ecosystem === 'golang' && !finalNs && finalName.includes('/')) {
    const idx = finalName.lastIndexOf('/');
    finalNs = finalName.slice(0, idx);
    finalName = finalName.slice(idx + 1);
  } else if (ecosystem === 'maven' && !finalNs && finalName.includes(':')) {
    const idx = finalName.indexOf(':');
    finalNs = finalName.slice(0, idx);
    finalName = finalName.slice(idx + 1);
  }

  const purl = buildPurl(ecosystem, finalName, version.trim(), finalNs);
  const comp                = {
    purl,
    ecosystem,
    name: finalName,
    version: version.trim(),
    scope,
    sourceFile,
  };
  if (finalNs) {
    comp.namespace = finalNs;
  }
  return comp;
}

// ---------------------------------------------------------------------------
// Individual Format Parsers
// ---------------------------------------------------------------------------

function extractNpmNameFromPath(pkgPath        )                {
  const marker = 'node_modules/';
  const idx = pkgPath.lastIndexOf(marker);
  if (idx === -1) return null;
  const sub = pkgPath.slice(idx + marker.length);
  return sub.length > 0 ? sub : null;
}

function parsePackageLockJson(content        , sourceFile        )                  {
  let parsed         ;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    throw new Error(
      `Invalid package-lock.json in ${sourceFile}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error(`Invalid package-lock.json root in ${sourceFile}`);
  }
  const root = parsed                           ;
  const results                  = [];

  // Lockfile v2 / v3 format (`packages` map)
  if (root.packages && typeof root.packages === 'object' && !Array.isArray(root.packages)) {
    const packages = root.packages                           ;
    for (const [pkgPath, rawEntry] of Object.entries(packages)) {
      if (pkgPath === '' || !rawEntry || typeof rawEntry !== 'object') continue;
      const entry = rawEntry                           ;
      if (entry.link === true) continue;
      const version = typeof entry.version === 'string' ? entry.version.trim() : '';
      if (!version) continue;

      const name =
        typeof entry.name === 'string' && entry.name.trim().length > 0
          ? entry.name.trim()
          : extractNpmNameFromPath(pkgPath);
      if (!name) continue;

      let scope                  = 'prod';
      if (entry.dev === true || entry.devOptional === true) {
        scope = 'dev';
      } else if (entry.optional === true) {
        scope = 'optional';
      }

      results.push(makeComponent('npm', name, version, scope, sourceFile));
    }
    return deduplicateComponents(results);
  }

  // Fallback for lockfile v1 format (`dependencies` tree)
  const walkDeps = (depsObj                         , parentScope                 )       => {
    for (const [name, rawEntry] of Object.entries(depsObj)) {
      if (!rawEntry || typeof rawEntry !== 'object') continue;
      const entry = rawEntry                           ;
      const version = typeof entry.version === 'string' ? entry.version.trim() : '';
      let scope                  = parentScope;
      if (entry.dev === true) {
        scope = 'dev';
      } else if (entry.optional === true && scope !== 'dev') {
        scope = 'optional';
      }
      if (version) {
        results.push(makeComponent('npm', name, version, scope, sourceFile));
      }
      if (entry.dependencies && typeof entry.dependencies === 'object') {
        walkDeps(entry.dependencies                           , scope);
      }
    }
  };

  if (root.dependencies && typeof root.dependencies === 'object') {
    walkDeps(root.dependencies                           , 'prod');
  }

  return deduplicateComponents(results);
}

function parsePnpmPackageKey(rawKey        )                                           {
  let key = rawKey.trim();
  // Strip surrounding YAML quotes
  if ((key.startsWith("'") && key.endsWith("'")) || (key.startsWith('"') && key.endsWith('"'))) {
    key = key.slice(1, -1);
  }
  // Strip leading slash (pnpm v5/v6)
  if (key.startsWith('/')) {
    key = key.slice(1);
  }
  // Strip peer dependency suffixes: `(react@18.2.0)` or `_react@18.2.0`
  const parenIdx = key.indexOf('(');
  if (parenIdx !== -1) {
    key = key.slice(0, parenIdx);
  }

  // Support both `name@version` (v6/v9) and `name/version` (v5)
  const searchStart = key.startsWith('@') ? key.indexOf('/') + 1 : 0;
  if (key.startsWith('@') && searchStart === 0) return null;

  const atIdx = key.indexOf('@', searchStart);
  if (atIdx !== -1) {
    const name = key.slice(0, atIdx);
    let version = key.slice(atIdx + 1);
    const underscoreIdx = version.indexOf('_');
    if (underscoreIdx !== -1) {
      version = version.slice(0, underscoreIdx);
    }
    if (!name || !version) return null;
    return { name, version };
  }

  // v5 format: `lodash/4.17.21` or `@scope/pkg/1.2.3`
  const slashIdx = key.indexOf('/', searchStart);
  if (slashIdx !== -1) {
    const name = key.slice(0, slashIdx);
    let version = key.slice(slashIdx + 1);
    const underscoreIdx = version.indexOf('_');
    if (underscoreIdx !== -1) {
      version = version.slice(0, underscoreIdx);
    }
    if (!name || !version) return null;
    return { name, version };
  }

  return null;
}

function parsePnpmLockYaml(content        , sourceFile        )                  {
  const lines = content.split(/\r?\n/);
  const results                  = [];
  const devDirectNames = new Set        ();
  const prodDirectNames = new Set        ();

  // Pass 1: detect direct dependency groups in top-level or importers section
  let topSection = '';
  let importerSubSection = '';
  for (const rawLine of lines) {
    const line = rawLine.replace(/\t/g, '  ');
    if (line.trim() === '' || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (indent === 0) {
      topSection = trimmed.endsWith(':') ? trimmed.slice(0, -1) : trimmed;
      importerSubSection = '';
      continue;
    }

    if (topSection === 'dependencies' || topSection === 'devDependencies') {
      if (indent === 2 && trimmed.endsWith(':')) {
        const pkgName = trimmed.slice(0, -1).replace(/^['"]|['"]$/g, '');
        if (topSection === 'devDependencies') devDirectNames.add(pkgName);
        else prodDirectNames.add(pkgName);
      }
    } else if (topSection === 'importers') {
      if (indent === 4 && trimmed.endsWith(':')) {
        importerSubSection = trimmed.slice(0, -1);
      } else if (indent === 6 && trimmed.endsWith(':')) {
        const pkgName = trimmed.slice(0, -1).replace(/^['"]|['"]$/g, '');
        if (importerSubSection === 'devDependencies') devDirectNames.add(pkgName);
        else if (importerSubSection === 'dependencies') prodDirectNames.add(pkgName);
      }
    }
  }

  // Pass 2: parse `packages:` section entries
  let inPackages = false;
  let currentPkg                                                                            = null;

  const flushCurrent = ()       => {
    if (!currentPkg) return;
    let scope                  = 'prod';
    if (currentPkg.dev) {
      scope = 'dev';
    } else if (currentPkg.optional) {
      scope = 'optional';
    } else if (devDirectNames.has(currentPkg.name) && !prodDirectNames.has(currentPkg.name)) {
      scope = 'dev';
    }
    results.push(makeComponent('npm', currentPkg.name, currentPkg.version, scope, sourceFile));
    currentPkg = null;
  };

  for (const rawLine of lines) {
    const line = rawLine.replace(/\t/g, '  ');
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;

    if (indent === 0) {
      if (inPackages) flushCurrent();
      inPackages = trimmed === 'packages:';
      continue;
    }

    if (!inPackages) continue;

    if (indent === 2 && trimmed.endsWith(':')) {
      flushCurrent();
      const keyPart = trimmed.slice(0, -1);
      const parsed = parsePnpmPackageKey(keyPart);
      if (parsed) {
        currentPkg = { name: parsed.name, version: parsed.version, dev: false, optional: false };
      }
    } else if (currentPkg && indent >= 4) {
      if (trimmed === 'dev: true') {
        currentPkg.dev = true;
      } else if (trimmed === 'optional: true') {
        currentPkg.optional = true;
      }
    }
  }
  flushCurrent();

  return deduplicateComponents(results);
}

function unquoteTomlString(raw        )         {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseCargoLock(content        , sourceFile        )                  {
  const lines = content.split(/\r?\n/);
  const results                  = [];
  let inPackage = false;
  let name = '';
  let version = '';

  const flush = ()       => {
    if (inPackage && name && version) {
      results.push(makeComponent('cargo', name, version, 'prod', sourceFile));
    }
    name = '';
    version = '';
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed === '[[package]]') {
      flush();
      inPackage = true;
      continue;
    }
    if (trimmed.startsWith('[')) {
      flush();
      inPackage = false;
      continue;
    }
    if (!inPackage) continue;

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const value = unquoteTomlString(trimmed.slice(eqIdx + 1));
    if (key === 'name') name = value;
    else if (key === 'version') version = value;
  }
  flush();

  return deduplicateComponents(results);
}

function parseGoSum(content        , sourceFile        )                  {
  const lines = content.split(/\r?\n/);
  const results                  = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) continue;
    const modPath = parts[0] ?? '';
    let version = parts[1] ?? '';
    if (!modPath || !version) continue;

    if (version.endsWith('/go.mod')) {
      version = version.slice(0, -'/go.mod'.length);
    }
    if (!version) continue;
    results.push(makeComponent('golang', modPath, version, 'prod', sourceFile));
  }

  return deduplicateComponents(results);
}

function parseRequirementsTxt(content        , sourceFile        )                  {
  const lines = content.split(/\r?\n/);
  const results                  = [];

  // Join backslash-continued lines
  const joinedLines           = [];
  let buffer = '';
  for (const rawLine of lines) {
    const stripped = rawLine.trimEnd();
    if (stripped.endsWith('\\')) {
      buffer += stripped.slice(0, -1).trim() + ' ';
    } else {
      joinedLines.push((buffer + stripped).trim());
      buffer = '';
    }
  }
  if (buffer.trim()) joinedLines.push(buffer.trim());

  const reqRegex = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(===|==|~=|>=)\s*([A-Za-z0-9.*+!_-]+)/;

  for (const line of joinedLines) {
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;
    // Strip inline comments and environment markers
    const withoutComment = (line.split('#')[0] ?? '').trim();
    const withoutMarker = (withoutComment.split(';')[0] ?? '').trim();
    if (!withoutMarker) continue;
    // Strip trailing `--hash=...`
    const withoutOptions = (withoutMarker.split(/\s+--/)[0] ?? '').trim();
    const match = reqRegex.exec(withoutOptions);
    if (!match) continue;
    const pkgName = match[1];
    const version = match[3];
    if (!pkgName || !version) continue;
    results.push(makeComponent('pypi', pkgName, version, 'prod', sourceFile));
  }

  return deduplicateComponents(results);
}

function parsePoetryLock(content        , sourceFile        )                  {
  const lines = content.split(/\r?\n/);
  const results                  = [];
  let inPackage = false;
  let name = '';
  let version = '';
  let category = '';
  let groups           = [];
  let optional = false;

  const flush = ()       => {
    if (inPackage && name && version) {
      let scope                  = 'prod';
      const lowerCat = category.toLowerCase();
      if (
        lowerCat === 'dev' ||
        (groups.length > 0 && groups.every((g) => g === 'dev' || g === 'test' || g === 'lint'))
      ) {
        scope = 'dev';
      } else if (optional) {
        scope = 'optional';
      }
      results.push(makeComponent('pypi', name, version, scope, sourceFile));
    }
    name = '';
    version = '';
    category = '';
    groups = [];
    optional = false;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed === '[[package]]') {
      flush();
      inPackage = true;
      continue;
    }
    if (trimmed.startsWith('[')) {
      // Sub-tables like `[package.dependencies]` belong to the current package but shouldn't overwrite name/version
      if (!trimmed.startsWith('[package.')) {
        flush();
        inPackage = false;
      } else {
        // Flush current package header fields before sub-table so sub-table keys aren't confused
        flush();
        inPackage = false;
      }
      continue;
    }
    if (!inPackage) continue;

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();

    if (key === 'name') name = unquoteTomlString(rawVal);
    else if (key === 'version') version = unquoteTomlString(rawVal);
    else if (key === 'category') category = unquoteTomlString(rawVal);
    else if (key === 'optional') optional = rawVal === 'true';
    else if (key === 'groups' && rawVal.startsWith('[') && rawVal.endsWith(']')) {
      groups = rawVal
        .slice(1, -1)
        .split(',')
        .map((item) => unquoteTomlString(item).toLowerCase())
        .filter((item) => item.length > 0);
    }
  }
  flush();

  return deduplicateComponents(results);
}

export const MAX_POM_DEPENDENCIES = 5_000;

function parsePomXml(content        , sourceFile        )                  {
  // Strip XML comments
  const cleaned = content.replace(/<!--[\s\S]*?-->/g, '');
  const props = new Map                ();

  // Strip non-project dependency sections (<parent>, <build>, <dependencyManagement>,
  // <pluginManagement>, <reporting>) before resolving project.version and scanning dependencies.
  const withoutAuxiliarySections = cleaned
    .replace(/<parent>[\s\S]*?<\/parent>/g, '')
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
    .replace(/<pluginManagement>[\s\S]*?<\/pluginManagement>/g, '')
    .replace(/<build>[\s\S]*?<\/build>/g, '')
    .replace(/<reporting>[\s\S]*?<\/reporting>/g, '');

  // Extract project version if present at top level (ignoring <parent>, <build>, <dependencies>)
  const withoutDeps = withoutAuxiliarySections.replace(/<dependencies>[\s\S]*?<\/dependencies>/g, '');
  const projectVerMatch = /<version>([^<]+)<\/version>/.exec(withoutDeps);
  if (projectVerMatch?.[1]) {
    props.set('project.version', projectVerMatch[1].trim());
  }

  // Extract <properties>...</properties>
  const propsBlockMatch = /<properties>([\s\S]*?)<\/properties>/.exec(withoutAuxiliarySections);
  if (propsBlockMatch?.[1]) {
    const propRegex = /<([A-Za-z0-9._-]+)>([^<]*)<\/\1>/g;
    let m                        ;
    while ((m = propRegex.exec(propsBlockMatch[1])) !== null) {
      if (m[1] && m[2] !== undefined) {
        props.set(m[1].trim(), m[2].trim());
      }
    }
  }

  const resolveProps = (val        )         =>
    val.replace(/\$\{([^}]+)\}/g, (_, key        ) => props.get(key.trim()) ?? `\${${key}}`);

  const results                  = [];
  const depRegex = /<dependency>([\s\S]*?)<\/dependency>/g;
  let match                        ;
  let depTagCount = 0;

  while ((match = depRegex.exec(withoutAuxiliarySections)) !== null) {
    depTagCount++;
    if (depTagCount > MAX_POM_DEPENDENCIES) {
      throw new Error(
        `pom.xml ${sourceFile} exceeds MAX_POM_DEPENDENCIES (${MAX_POM_DEPENDENCIES})`,
      );
    }
    const block = match[1] ?? '';
    const groupMatch = /<groupId>([^<]+)<\/groupId>/.exec(block);
    const artifactMatch = /<artifactId>([^<]+)<\/artifactId>/.exec(block);
    const versionMatch = /<version>([^<]+)<\/version>/.exec(block);
    const scopeMatch = /<scope>([^<]+)<\/scope>/.exec(block);
    const optionalMatch = /<optional>([^<]+)<\/optional>/.exec(block);

    const groupId = groupMatch?.[1] ? resolveProps(groupMatch[1].trim()) : '';
    const artifactId = artifactMatch?.[1] ? resolveProps(artifactMatch[1].trim()) : '';
    const version = versionMatch?.[1] ? resolveProps(versionMatch[1].trim()) : '';

    if (!groupId || !artifactId || !version || version.includes('${')) continue;

    const rawScope = scopeMatch?.[1]?.trim().toLowerCase() ?? 'compile';
    const isOptional = optionalMatch?.[1]?.trim().toLowerCase() === 'true';

    let scope                  = 'prod';
    if (rawScope === 'test' || rawScope === 'provided' || rawScope === 'system') {
      scope = 'dev';
    } else if (isOptional) {
      scope = 'optional';
    }

    results.push(makeComponent('maven', artifactId, version, scope, sourceFile, groupId));
  }

  return deduplicateComponents(results);
}

function parseCycloneDxJson(content        , sourceFile        )                  {
  let parsed         ;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    throw new Error(
      `Invalid CycloneDX JSON in ${sourceFile}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error(`Invalid CycloneDX JSON root in ${sourceFile}`);
  }
  const root = parsed                           ;
  if (root.bomFormat !== 'CycloneDX') {
    throw new Error(`Expected bomFormat "CycloneDX" in ${sourceFile}`);
  }

  const rawComponents = Array.isArray(root.components) ? root.components : [];
  const results                  = [];

  for (const item of rawComponents) {
    if (!item || typeof item !== 'object') continue;
    const comp = item                           ;
    const rawScope = typeof comp.scope === 'string' ? comp.scope.toLowerCase() : 'required';
    let scope                  = 'prod';
    if (rawScope === 'excluded') scope = 'dev';
    else if (rawScope === 'optional') scope = 'optional';

    if (typeof comp.purl === 'string' && comp.purl.trim().length > 0) {
      const parsedPurl = parsePurl(comp.purl);
      if (parsedPurl && parsedPurl.version) {
        results.push(
          makeComponent(
            parsedPurl.ecosystem,
            parsedPurl.name,
            parsedPurl.version,
            scope,
            sourceFile,
            parsedPurl.namespace,
          ),
        );
        continue;
      }
    }

    // Fallback: build from group/name/version if ecosystem property is present
    const name = typeof comp.name === 'string' ? comp.name.trim() : '';
    const version = typeof comp.version === 'string' ? comp.version.trim() : '';
    const group = typeof comp.group === 'string' ? comp.group.trim() : undefined;
    if (!name || !version) continue;

    let ecosystem                          = null;
    if (Array.isArray(comp.properties)) {
      for (const prop of comp.properties) {
        if (
          prop &&
          typeof prop === 'object' &&
          (prop                           ).name === 'cra-switch:ecosystem' &&
          typeof (prop                           ).value === 'string'
        ) {
          ecosystem = normalizeEcosystemName((prop                           ).value          );
        }
      }
    }
    if (ecosystem) {
      results.push(makeComponent(ecosystem, name, version, scope, sourceFile, group));
    } else if (typeof comp.purl === 'string' && comp.purl.trim().startsWith('pkg:')) {
      results.push({
        purl: comp.purl.trim(),
        ecosystem: 'generic'                               ,
        name,
        version,
        ...(group ? { namespace: group } : {}),
        scope,
        sourceFile,
      });
    } else {
      const genericPurl = group
        ? `pkg:generic/${encodeURIComponent(group)}/${encodeURIComponent(name)}@${encodeURIComponent(version)}`
        : `pkg:generic/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
      results.push({
        purl: genericPurl,
        ecosystem: 'generic'                               ,
        name,
        version,
        ...(group ? { namespace: group } : {}),
        scope,
        sourceFile,
      });
    }
  }

  return deduplicateComponents(results);
}

/**
 * Parses an SPDX 2.3 (or 2.2) JSON SBOM, extracting `packages[].externalRefs`
 * (`referenceType === 'purl'`) and falling back to `pkg:generic/<name>@<version>`.
 * Enforces `SCAN_LIMITS.maxLockfileBytes`.
 */
export function parseSpdxSbom(rawJson        , sourceFile = 'spdx.json')                  {
  const byteLength = utf8ToBytes(rawJson).byteLength;
  if (byteLength > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `SPDX SBOM ${sourceFile} exceeds SCAN_LIMITS.maxLockfileBytes (${byteLength} > ${SCAN_LIMITS.maxLockfileBytes})`,
    );
  }

  let parsed         ;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(
      `Invalid SPDX JSON in ${sourceFile}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid SPDX JSON root in ${sourceFile}`);
  }

  const root = parsed                           ;
  const spdxVersion = typeof root.spdxVersion === 'string' ? root.spdxVersion.trim() : '';
  const spdxId = typeof root.SPDXID === 'string' ? root.SPDXID.trim() : '';
  if (!spdxVersion.toUpperCase().startsWith('SPDX-') && spdxId !== 'SPDXRef-DOCUMENT') {
    throw new Error(`Expected SPDX document (spdxVersion "SPDX-2.x") in ${sourceFile}`);
  }

  const rawPackages = Array.isArray(root.packages) ? root.packages : [];
  const docDescribes = new Set        (
    Array.isArray(root.documentDescribes)
      ? root.documentDescribes.filter((x)              => typeof x === 'string')
      : [],
  );

  const results                  = [];
  for (const item of rawPackages) {
    if (!item || typeof item !== 'object') continue;
    const pkg = item                           ;
    const pkgSpdxId = typeof pkg.SPDXID === 'string' ? pkg.SPDXID.trim() : '';
    const pkgName = typeof pkg.name === 'string' ? pkg.name.trim() : '';
    const pkgVersion = typeof pkg.versionInfo === 'string' ? pkg.versionInfo.trim() : '';

    // Extract PURL from externalRefs (`referenceType === 'purl'`)
    let rawPurl                    ;
    if (Array.isArray(pkg.externalRefs)) {
      for (const ref of pkg.externalRefs) {
        if (!ref || typeof ref !== 'object') continue;
        const r = ref                           ;
        if (
          typeof r.referenceType === 'string' &&
          r.referenceType.trim().toLowerCase() === 'purl' &&
          typeof r.referenceLocator === 'string' &&
          r.referenceLocator.trim().startsWith('pkg:')
        ) {
          rawPurl = r.referenceLocator.trim();
          break;
        }
      }
    }

    // Skip top-level described document package when it has no external PURL and no versionInfo
    if (!rawPurl && (!pkgName || !pkgVersion)) {
      continue;
    }
    if (!rawPurl && pkgSpdxId && docDescribes.has(pkgSpdxId) && rawPackages.length > 1) {
      // If root package has no purl and there are child packages, skip the root container entry
      continue;
    }

    if (rawPurl) {
      const parsedPurl = parsePurl(rawPurl);
      if (parsedPurl) {
        const version = parsedPurl.version ?? pkgVersion;
        if (version) {
          results.push(
            makeComponent(
              parsedPurl.ecosystem,
              parsedPurl.name,
              version,
              'prod',
              sourceFile,
              parsedPurl.namespace,
            ),
          );
          continue;
        }
      }

      // Preserve non-5-ecosystem PURLs (e.g. pkg:generic/..., pkg:deb/..., pkg:rpm/...)
      const fallbackName = pkgName || rawPurl.slice(4).split('@')[0] || 'unknown';
      const atIdx = rawPurl.lastIndexOf('@');
      const fallbackVer =
        pkgVersion || (atIdx > rawPurl.lastIndexOf('/') ? rawPurl.slice(atIdx + 1) : '0.0.0');
      results.push({
        purl: rawPurl,
        ecosystem: 'generic'                               ,
        name: fallbackName,
        version: fallbackVer,
        scope: 'prod',
        sourceFile,
      });
      continue;
    }

    // Fallback: pkg:generic/<name>@<version>
    results.push({
      purl: `pkg:generic/${encodeURIComponent(pkgName)}@${encodeURIComponent(pkgVersion)}`,
      ecosystem: 'generic'                               ,
      name: pkgName,
      version: pkgVersion,
      scope: 'prod',
      sourceFile,
    });
  }

  return deduplicateComponents(results);
}

// ---------------------------------------------------------------------------
// Public Entrypoints
// ---------------------------------------------------------------------------

/**
 * Parses a single lockfile or CycloneDX/SPDX SBOM input, enforcing SCAN_LIMITS.maxLockfileBytes.
 */
export function parseLockfile(input                                       )                  {
  const byteLength = utf8ToBytes(input.content).byteLength;
  if (byteLength > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `Lockfile ${input.path} exceeds SCAN_LIMITS.maxLockfileBytes (${byteLength} > ${SCAN_LIMITS.maxLockfileBytes})`,
    );
  }

  const kind = input.kind ?? detectLockfileKind(input.path);
  if (!kind) {
    throw new Error(`Unsupported lockfile kind for path: ${input.path}`);
  }

  switch (kind) {
    case 'package-lock.json':
      return parsePackageLockJson(input.content, input.path);
    case 'pnpm-lock.yaml':
      return parsePnpmLockYaml(input.content, input.path);
    case 'Cargo.lock':
      return parseCargoLock(input.content, input.path);
    case 'go.sum':
      return parseGoSum(input.content, input.path);
    case 'requirements.txt':
      return parseRequirementsTxt(input.content, input.path);
    case 'poetry.lock':
      return parsePoetryLock(input.content, input.path);
    case 'pom.xml':
      return parsePomXml(input.content, input.path);
    case 'cyclonedx.json':
      return parseCycloneDxJson(input.content, input.path);
    case 'spdx.json':
      return parseSpdxSbom(input.content, input.path);
  }
}

/**
 * Parses a batch of lockfiles for a repository, enforcing SCAN_LIMITS.maxLockfilesPerRepo
 * and SCAN_LIMITS.maxLockfileBytes.
 */
export function parseLockfiles(
  inputs                                              ,
)                   {
  const limited = inputs.slice(0, SCAN_LIMITS.maxLockfilesPerRepo);
  const skippedFiles = inputs.slice(SCAN_LIMITS.maxLockfilesPerRepo).map((i) => i.path);
  const allComponents                  = [];
  const errors                                         = [];
  let processedFiles = 0;

  for (const input of limited) {
    try {
      const parsed = parseLockfile(input);
      allComponents.push(...parsed);
      processedFiles++;
    } catch (err) {
      errors.push({
        path: input.path,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return {
    components: deduplicateComponents(allComponents),
    processedFiles,
    skippedFiles,
    errors,
  };
}
