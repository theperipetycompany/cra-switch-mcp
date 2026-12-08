# CRA-Switch MCP Server (`@craswitch/mcp-server`)

[![theperipetycompany/cra-switch-mcp MCP server](https://glama.ai/mcp/servers/theperipetycompany/cra-switch-mcp/badges/score.svg)](https://glama.ai/mcp/servers/theperipetycompany/cra-switch-mcp)

Zero-dependency Model Context Protocol (MCP) server for **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14** vulnerability triage, ENISA Single Reporting Platform (SRP) 24h/72h/14d draft worksheets, EU-27 CSIRT routing, `.cra-vex.json` v2 management, and Ed25519 OpenVEX signature verification.

Maintained by **The Peripety Company, LLC** — Official MCP Registry ID: **`dev.craswitch/mcp-server`**.

Available in **two transports** (both require zero API keys to start):

1. **Hosted Remote Streamable HTTP MCP (Recommended — Zero Install):** `https://mcp.craswitch.dev/mcp`
2. **Local Stdio MCP (Zero Runtime Dependencies, Node.js `>= 22`):** `npx -y @craswitch/mcp-server` or `node ./dist/cli.js`

---

## Try it on Glama

CRA-Switch is verified and live in both Glama catalogs:

- **Open-Source MCP Server Listing (6/6 stdio tools verified):** **[glama.ai/mcp/servers/theperipetycompany/cra-switch-mcp](https://glama.ai/mcp/servers/theperipetycompany/cra-switch-mcp)** — browse all tools, check the live quality score, or deploy/try in browser
- **Hosted Remote Connector Listing (100% 24h uptime):** **[glama.ai/mcp/connectors/dev.craswitch/mcp-server](https://glama.ai/mcp/connectors/dev.craswitch/mcp-server)**
- Test the live endpoint directly in your browser using **[Glama MCP Inspector](https://glama.ai/mcp/inspector)** (`https://mcp.craswitch.dev/mcp`)

Full connector documentation, OAuth 2.1 + PKCE S256 details, and privacy/DPA notices: **[https://craswitch.dev/docs/mcp](https://craswitch.dev/docs/mcp)**

---

## Quick Start

### Option 1: Hosted Remote Streamable HTTP (`https://mcp.craswitch.dev/mcp`)

Works immediately with no local Node installation. Three Tier A specifier tools are free with zero authentication; optional Tier B workspace tools use OAuth 2.1 + PKCE S256 + RFC 7591 Dynamic Client Registration.

**Claude Code:**
```bash
claude mcp add --transport http craswitch https://mcp.craswitch.dev/mcp
```

**VS Code / GitHub Copilot (`.vscode/mcp.json`):**
```json
{
  "servers": {
    "cra-switch": {
      "type": "http",
      "url": "https://mcp.craswitch.dev/mcp"
    }
  }
}
```

**Cursor / Windsurf / Generic Streamable HTTP Clients:**
```json
{
  "mcpServers": {
    "craswitch-remote": {
      "type": "streamable-http",
      "url": "https://mcp.craswitch.dev/mcp"
    }
  }
}
```

---

### Option 2: Local Stdio MCP (`npx -y @craswitch/mcp-server`)

Pure ESM JavaScript (`Node.js >= 22.0.0`, zero external npm dependencies). Ideal for local lockfile scanning (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`, `requirements.txt`, `poetry.lock`, `pom.xml`), `.cra-vex.json` v2 authoring, and offline fallback triage.

**Claude Code:**
```bash
claude mcp add craswitch -- npx -y @craswitch/mcp-server
```

**Cline / Cursor / Claude Desktop (`mcp_settings.json` / `claude_desktop_config.json`):**
```json
{
  "mcpServers": {
    "craswitch": {
      "command": "npx",
      "args": ["-y", "@craswitch/mcp-server"],
      "env": {
        "CRA_SWITCH_URL": "https://craswitch.dev"
      }
    }
  }
}
```

**Running directly from a git clone (zero `npm install` needed):**
```bash
git clone https://github.com/theperipetycompany/cra-switch-mcp.git
cd cra-switch-mcp
npm test
node ./dist/cli.js
```

> Automated agents (such as Cline) can also follow [`llms-install.md`](./llms-install.md) for deterministic one-step setup.

---

## Exposed Tools

### Hosted Remote Streamable HTTP Tools (`https://mcp.craswitch.dev/mcp`)

| Tool | Auth Tier | Description |
| --- | --- | --- |
| `triage_cve_cra_art14` | Free (Zero Auth) | Correlates a CVE/EUVD/GHSA identifier or summary against live CISA KEV, ENISA EUVD, and OSV exploit feeds under a 4-state EU CRA Article 14 triage boundary. |
| `calculate_art14_deadlines` | Free (Zero Auth) | Calculates exact UTC EU CRA Article 14 statutory deadlines: 24h Early Warning, 72h Notification, and 14-day / +1 calendar month Final Report (including micro/small enterprise nuance). |
| `map_national_csirt_cdac` | Free (Zero Auth) | Maps any of the 27 EU Member States (and non-EU manufacturer nexus waterfall) to its official Coordinator CSIRT (CDaC) and manual ENISA SRP routing checklist. |
| `open_art14_incident_clock` | Paid Workspace (OAuth 2.1) | Opens a monitored EU CRA Article 14 incident countdown clock inside your authorized CRA-Switch workspace. |
| `draft_enisa_srp_packet` | Paid Workspace (OAuth 2.1) | Generates a human-reviewable ENISA SRP Early Warning (24h), Notification (72h), or Final Report draft packet using workspace SBOM PURLs. Never auto-submits to ENISA. |
| `list_active_cra_clocks` | Paid Workspace (OAuth 2.1) | Lists active EU CRA Article 14 incident clocks and open repository exploit alerts scoped to your workspace. |

### Local Stdio Tools (`@craswitch/mcp-server`)

| Tool | Description |
| --- | --- |
| `craswitch_scan_lockfile` | Scans a lockfile or CycloneDX/SPDX SBOM via `POST https://craswitch.dev/api/v1/scan` with local core fallback. Raw matches enter `triage_required` and never automatically start a 24h statutory clock. |
| `craswitch_init_vex` | Scaffolds a valid `.cra-vex.json` v2 document (`securityContactEmail`, `coordinatorCsirt`, `euMemberStatesDistributed`, `suppressions`, `triageEvents`). |
| `craswitch_add_suppression` | Appends a spec-compliant OpenVEX v0.2.0 `not_affected` suppression and auditable `triageEvents` timestamp entry to `.cra-vex.json` v2. |
| `craswitch_draft_enisa_srp` | Generates a 1:1 ENISA SRP manual web-form copy-paste worksheet plus a parallel Article 14(8) customer advisory draft. Never auto-submits to ENISA. |
| `verify_vex_signature` | Fetches `GET /.well-known/vex.json?repo=<org>/<repo>` and cryptographically verifies its Ed25519 signature via WebCrypto (`crypto.subtle`). |
| `scan_lockfile_kev` | Legacy alias for lockfile KEV scanning (preserved for v1 compatibility). |

---

## Legal & Safety Boundary

> **DRAFT COMPLIANCE WORKFLOW AID ONLY — NOT LEGAL ADVICE.**
> Operated by **The Peripety Company, LLC (a Maine limited liability company)** ([`https://craswitch.dev`](https://craswitch.dev) · [Privacy](https://craswitch.dev/legal/privacy) · [Terms](https://craswitch.dev/legal/terms) · [DPA](https://craswitch.dev/legal/dpa)). CRA-Switch aggregates public vulnerability feeds (CISA KEV, ENISA EUVD, OSV) on a best-effort basis and **NEVER auto-submits reports to ENISA**. Manual vendor verification and official filing via `https://portal.cra-srp.enisa.europa.eu` remain mandatory.

## License

MIT — see [`LICENSE`](./LICENSE).
