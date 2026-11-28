# Package Security & Health Auditor (npm & PyPI + OSV.dev)

Zero-proxy Apify Store & MCP Actor that audits **npm** and **PyPI** packages via official public registries and **OSV.dev** vulnerability databases, producing a deterministic `healthScore` (0-100), `riskLevel`, CVE count, deprecation status, release freshness, and download stats.

## Designed for AI Agents & CI/CD (MCP-Ready)

Use this Actor when an AI coding assistant (Claude, Cursor, Windsurf) or dependency-review pipeline asks:
- *"Audit these npm and Python packages before adding them to package.json / requirements.txt."*
- *"Check whether any dependencies have known OSV.dev CVEs, deprecation warnings, or stale releases."*

## Input Example

```json
{
  "packages": ["npm:lodash", "pypi:requests"],
  "defaultEcosystem": "npm",
  "includeVulnerabilities": true,
  "maxPackages": 50
}
```

## Local Tests

```bash
node --test test/actor.test.mjs
```
