# LLM / Agent Installation Guide — CRA-Switch MCP Server

This guide lets AI coding agents (Cline, Claude Code, Cursor, Windsurf, GitHub Copilot) install and verify the **CRA-Switch MCP Server** deterministically with zero API keys required.

## Prerequisites
- **Recommended (Remote Streamable HTTP):** Any MCP client supporting `streamable-http` / `http` transport. No Node.js or local installation needed.
- **Local Stdio (`@craswitch/mcp-server`):** `Node.js >= 22.0.0`. Zero third-party runtime dependencies. No API key or secret is required.

---

## Option A: Install Local Stdio Server via `npx` (Recommended for Cline)

Add the following entry to the user's MCP configuration file (for Cline, `cline_mcp_settings.json`; for Cursor, `.cursor/mcp.json`; for Claude Desktop, `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "craswitch": {
      "command": "npx",
      "args": ["-y", "@craswitch/mcp-server"],
      "env": {
        "CRA_SWITCH_URL": "https://craswitch.dev"
      },
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Alternative Local Setup from Cloned Repository
If `npx` is unavailable or offline operation is preferred:
1. Clone `https://github.com/theperipetycompany/cra-switch-mcp.git` into the user's MCP servers directory (no `npm install` or build step is needed — `dist/` ships pre-built pure ESM JavaScript with zero dependencies).
2. Configure the MCP server entry with the absolute path to `dist/cli.js`:
```json
{
  "mcpServers": {
    "craswitch": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/cra-switch-mcp/dist/cli.js"],
      "env": {
        "CRA_SWITCH_URL": "https://craswitch.dev"
      },
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

---

## Option B: Connect to Hosted Remote Streamable HTTP Endpoint

If the client supports remote Streamable HTTP MCP servers:

- **URL:** `https://mcp.craswitch.dev/mcp`
- **Transport:** `streamable-http` / `http`
- **Auth:** None required for the 3 free Tier A tools (`triage_cve_cra_art14`, `calculate_art14_deadlines`, `map_national_csirt_cdac`). Optional OAuth 2.1 + PKCE S256 for paid workspace tools.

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

## Verification

1. For local stdio, run `npm test` inside the repository or call MCP `tools/list` and confirm these 6 tools are registered:
   - `craswitch_scan_lockfile`
   - `craswitch_init_vex`
   - `craswitch_add_suppression`
   - `craswitch_draft_enisa_srp`
   - `verify_vex_signature`
   - `scan_lockfile_kev`
2. For remote HTTP, call `tools/list` on `https://mcp.craswitch.dev/mcp` and confirm `triage_cve_cra_art14`, `calculate_art14_deadlines`, and `map_national_csirt_cdac` are available.
3. **Important safety constraint:** CRA-Switch is an advisory compliance workflow tool only and never auto-submits reports to ENISA.
