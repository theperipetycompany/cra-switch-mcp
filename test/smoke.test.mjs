import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../dist/cli.js');

function runStdioRpc(messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, CRA_SWITCH_URL: 'https://craswitch.dev' },
    });

    let stdout = '';
    let stderr = '';
    const responses = [];

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
      const lines = stdout.split('\n');
      stdout = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          responses.push(JSON.parse(trimmed));
        } catch {
          // ignore non-JSON debug lines
        }
      }
      if (responses.length >= messages.filter((m) => m.id !== undefined).length) {
        child.kill('SIGTERM');
      }
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });

    child.on('error', reject);
    child.on('close', () => resolve({ responses, stderr }));

    for (const msg of messages) {
      child.stdin.write(JSON.stringify(msg) + '\n');
    }
    child.stdin.end();
  });
}

test('stdio MCP server initializes, lists all 6 tools, and scaffolds .cra-vex.json v2', async () => {
  const { responses, stderr } = await runStdioRpc([
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'smoke-test', version: '1.0.0' },
      },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'craswitch_init_vex',
        arguments: {
          repo: 'acme-eu/payments-sdk',
          securityEmail: 'security@example.com',
          coordinatorCsirt: 'BSI (DE)',
          euMemberStates: ['DE', 'FR'],
        },
      },
    },
  ]);

  assert.equal(stderr.trim(), '', `Unexpected stderr: ${stderr}`);
  const initResp = responses.find((r) => r.id === 1);
  assert.ok(initResp?.result?.serverInfo?.name === '@craswitch/mcp-server');

  const listResp = responses.find((r) => r.id === 2);
  const toolNames = (listResp?.result?.tools ?? []).map((t) => t.name);
  for (const expected of [
    'craswitch_scan_lockfile',
    'craswitch_init_vex',
    'craswitch_add_suppression',
    'craswitch_draft_enisa_srp',
    'verify_vex_signature',
    'scan_lockfile_kev',
  ]) {
    assert.ok(toolNames.includes(expected), `Missing tool: ${expected}`);
  }

  const initVexResp = responses.find((r) => r.id === 3);
  assert.ok(!initVexResp?.result?.isError, 'craswitch_init_vex returned an error');
  const text = initVexResp?.result?.content?.[0]?.text ?? '';
  assert.ok(text.includes('security@example.com'), 'Expected securityContactEmail in scaffolded output');
});
