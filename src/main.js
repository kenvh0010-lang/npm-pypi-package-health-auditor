import { fileURLToPath } from 'node:url';

const EVENT_NAME = 'audited-package';

export function parsePackageSpec(rawSpec, defaultEcosystem = 'npm') {
  const s = String(rawSpec || '').trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  if (lower.startsWith('npm:')) {
    const name = s.slice(4).trim();
    return name ? { ecosystem: 'npm', name } : null;
  }
  if (lower.startsWith('pypi:')) {
    const name = s.slice(5).trim();
    return name ? { ecosystem: 'PyPI', name } : null;
  }
  const eco = String(defaultEcosystem || 'npm').toLowerCase() === 'pypi' ? 'PyPI' : 'npm';
  return { ecosystem: eco, name: s };
}

export function computeHealthScore({ vulnerabilityCount, deprecated, daysSincePublish, hasLicense, hasRepo }) {
  let score = 100;
  if (deprecated) score -= 45;
  score -= Math.min(50, (Number(vulnerabilityCount) || 0) * 20);
  if (typeof daysSincePublish === 'number') {
    if (daysSincePublish > 1095) score -= 25;
    else if (daysSincePublish > 730) score -= 15;
    else if (daysSincePublish > 365) score -= 5;
  }
  if (!hasLicense) score -= 10;
  if (!hasRepo) score -= 5;
  score = Math.max(0, Math.min(100, Math.round(score)));
  const riskLevel = score >= 80 && vulnerabilityCount === 0 && !deprecated
    ? 'low'
    : score >= 50
      ? 'medium'
      : 'high';
  return { healthScore: score, riskLevel };
}

function cleanRepoUrl(raw) {
  const s = typeof raw === 'string' ? raw : (raw && typeof raw.url === 'string' ? raw.url : '');
  if (!s) return null;
  return s.replace(/^git\+/, '').replace(/\.git$/i, '').trim() || null;
}

async function defaultFetchJson(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: { accept: 'application/json', 'user-agent': 'PackageHealthAuditor/1.0', ...(options.headers || {}) },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) return { ok: false, status: res.status, data: null };
  try {
    return { ok: true, status: res.status, data: await res.json() };
  } catch {
    return { ok: false, status: res.status, data: null };
  }
}

async function fetchNpmPackage(name, fetchJson) {
  const enc = encodeURIComponent(name);
  const reg = await fetchJson(`https://registry.npmjs.org/${enc}`);
  if (!reg.ok || !reg.data) return { error: `npm registry HTTP ${reg.status}` };

  const d = reg.data;
  const latestVersion = String(d['dist-tags']?.latest || '');
  const versionMeta = (latestVersion && d.versions?.[latestVersion]) || {};
  const lastPublishDate = (latestVersion && d.time?.[latestVersion]) || d.time?.modified || null;
  const deprecated = Boolean(versionMeta.deprecated);
  const license = typeof versionMeta.license === 'string'
    ? versionMeta.license
    : (typeof d.license === 'string' ? d.license : '');
  const repositoryUrl = cleanRepoUrl(versionMeta.repository || d.repository);

  let monthlyDownloads = null;
  const dl = await fetchJson(`https://api.npmjs.org/downloads/point/last-month/${enc}`);
  if (dl.ok && typeof dl.data?.downloads === 'number') monthlyDownloads = dl.data.downloads;

  return { latestVersion, license, lastPublishDate, deprecated, monthlyDownloads, repositoryUrl };
}

async function fetchPypiPackage(name, fetchJson) {
  const enc = encodeURIComponent(name);
  const res = await fetchJson(`https://pypi.org/pypi/${enc}/json`);
  if (!res.ok || !res.data?.info) return { error: `PyPI HTTP ${res.status}` };

  const info = res.data.info;
  const latestVersion = String(info.version || '');
  const relFiles = (latestVersion && res.data.releases?.[latestVersion]) || res.data.urls || [];
  const lastPublishDate = Array.isArray(relFiles) && relFiles[0]?.upload_time_iso_8601
    ? String(relFiles[0].upload_time_iso_8601)
    : null;
  const classifiers = Array.isArray(info.classifiers) ? info.classifiers : [];
  const deprecated = classifiers.some((c) => /Development Status :: 7 - Inactive/i.test(c));
  const license = String(info.license || '').split(/\r?\n/)[0].slice(0, 80).trim();
  const projectUrls = info.project_urls || {};
  const repositoryUrl = cleanRepoUrl(
    projectUrls.Source || projectUrls.Repository || projectUrls.GitHub || info.home_page || info.project_url
  );

  return { latestVersion, license, lastPublishDate, deprecated, monthlyDownloads: null, repositoryUrl };
}

async function fetchOsvVulns(ecosystem, name, version, fetchJson) {
  const body = version
    ? { package: { ecosystem, name }, version }
    : { package: { ecosystem, name } };
  const res = await fetchJson('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok || !Array.isArray(res.data?.vulns)) return [];
  return res.data.vulns.slice(0, 20).map((v) => ({
    id: String(v.id || ''),
    summary: String(v.summary || v.details || '').slice(0, 200),
  }));
}

export async function runAuditor(rawInput, deps = {}) {
  const src = rawInput && typeof rawInput === 'object' ? rawInput : {};
  const specs = Array.isArray(src.packages) ? src.packages : [];
  const defaultEcosystem = String(src.defaultEcosystem || 'npm');
  const includeVulns = src.includeVulnerabilities !== undefined ? Boolean(src.includeVulnerabilities) : true;
  const maxPackages = Math.max(1, Math.min(200, Number(src.maxPackages) || 50));

  const fetchJson = deps.fetchJson || defaultFetchJson;
  const pushData = deps.pushData || (async () => ({ chargedCount: 1, eventChargeLimitReached: false }));
  const setValue = deps.setValue || (async () => {});
  const nowMs = typeof deps.nowMs === 'number' ? deps.nowMs : Date.now();

  const seen = new Set();
  const pushed = [];
  const summaries = [];

  for (const rawSpec of specs) {
    if (pushed.length >= maxPackages) break;
    const spec = parsePackageSpec(rawSpec, defaultEcosystem);
    if (!spec) continue;
    const key = `${spec.ecosystem}:${spec.name.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const meta = spec.ecosystem === 'npm'
      ? await fetchNpmPackage(spec.name, fetchJson)
      : await fetchPypiPackage(spec.name, fetchJson);

    if (meta.error) {
      summaries.push({ ecosystem: spec.ecosystem, name: spec.name, error: meta.error });
      continue;
    }

    const vulns = includeVulns
      ? await fetchOsvVulns(spec.ecosystem, spec.name, meta.latestVersion, fetchJson)
      : [];

    let daysSincePublish = null;
    if (meta.lastPublishDate) {
      const ts = Date.parse(meta.lastPublishDate);
      if (Number.isFinite(ts)) daysSincePublish = Math.max(0, Math.floor((nowMs - ts) / 86400000));
    }

    const { healthScore, riskLevel } = computeHealthScore({
      vulnerabilityCount: vulns.length,
      deprecated: meta.deprecated,
      daysSincePublish,
      hasLicense: Boolean(meta.license),
      hasRepo: Boolean(meta.repositoryUrl),
    });

    const item = {
      ecosystem: spec.ecosystem,
      name: spec.name,
      latestVersion: meta.latestVersion,
      license: meta.license || 'Unknown',
      lastPublishDate: meta.lastPublishDate,
      daysSincePublish,
      deprecated: meta.deprecated,
      monthlyDownloads: meta.monthlyDownloads,
      vulnerabilityCount: vulns.length,
      vulnerabilities: vulns,
      healthScore,
      riskLevel,
      repositoryUrl: meta.repositoryUrl,
      checkedAt: new Date(nowMs).toISOString(),
    };

    const cr = await pushData(item, EVENT_NAME);
    const chargeLimitHit = Boolean(
      cr && (
        cr.eventChargeLimitReached === true ||
        (!('eventChargeLimitReached' in cr) && 'chargedCount' in cr && cr.chargedCount === 0)
      )
    );
    if (chargeLimitHit) break;
    pushed.push(item);
    summaries.push({ ecosystem: spec.ecosystem, name: spec.name, healthScore, riskLevel, vulnerabilityCount: vulns.length });
  }

  const output = { auditedPackages: pushed.length, packages: summaries };
  await setValue('OUTPUT', output);
  console.log(JSON.stringify(output));
  return { output, pushed };
}

async function runCli() {
  const { Actor } = await import('apify');
  await Actor.init();
  try {
    const input = await Actor.getInput();
    const res = await runAuditor(input, {
      pushData: (item, ev) => Actor.pushData(item, ev),
      setValue: (k, v) => Actor.setValue(k, v),
    });
    Actor.log.info('Run summary', res.output);
    await Actor.exit();
  } catch (err) {
    Actor.log.error('Actor failed', { error: err?.message || String(err) });
    await Actor.fail(err?.message || String(err));
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  runCli().catch((e) => { console.error(e); process.exitCode = 1; });
}
