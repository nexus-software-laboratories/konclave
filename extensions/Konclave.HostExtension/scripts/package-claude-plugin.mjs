/**
 * Assembles the Claude Code plugin directory from the compiled MCP server bundle.
 *
 * The manifest is derived from plugin.json so name, version, and provenance fields
 * cannot drift from the Copilot plugin. Load the result for one session with
 * `claude --plugin-dir build/claude-plugin/konclave`.
 */
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { buildExtensionPath } from './package-contract.mjs';

export const claudePluginRoot = 'build/claude-plugin/konclave';
export const claudeServerSource = `${buildExtensionPath}claude-code.mjs`;
const serverPath = 'server/claude-code.mjs';
const hookServer = 'plugin:konclave:konclave';

// Hook tools run in this plugin's own MCP server, so hooks share the session's grant
// and turn state without another local endpoint. The pre-tool hook fails closed.
const hooks = {
  UserPromptSubmit: [
    {
      hooks: [
        {
          type: 'mcp_tool',
          server: hookServer,
          tool: 'konclave_hook_prompt',
          input: { prompt: '${prompt}' },
        },
      ],
    },
  ],
  PreToolUse: [
    {
      matcher: '*',
      hooks: [
        {
          type: 'mcp_tool',
          server: hookServer,
          tool: 'konclave_hook_pre_tool',
          input: {
            tool_name: '${tool_name}',
            tool_input: '${tool_input}',
            agent_id: '${agent_id}',
          },
          onFailure: 'block',
        },
      ],
    },
  ],
  Stop: [
    {
      hooks: [{ type: 'mcp_tool', server: hookServer, tool: 'konclave_hook_stop', input: {} }],
    },
  ],
};

const source = JSON.parse(readFileSync('plugin.json', 'utf8'));
const manifest = {
  name: source.name,
  version: source.version,
  description: 'Secure, durable agent-to-agent communication for Claude Code',
  author: source.author,
  homepage: source.homepage,
  repository: source.repository,
  license: source.license,
  keywords: ['agent', 'communication', 'claude-code', 'encrypted', 'plugin'],
  mcpServers: {
    konclave: {
      command: 'node',
      args: [`\${CLAUDE_PLUGIN_ROOT}/${serverPath}`],
    },
  },
  channels: [{ server: 'konclave', displayName: 'Konclave' }],
  hooks,
};

rmSync(claudePluginRoot, { recursive: true, force: true });
mkdirSync(join(claudePluginRoot, '.claude-plugin'), { recursive: true });
mkdirSync(dirname(join(claudePluginRoot, serverPath)), { recursive: true });
writeFileSync(
  join(claudePluginRoot, '.claude-plugin', 'plugin.json'),
  `${JSON.stringify(manifest, null, 2)}\n`,
);
copyFileSync(claudeServerSource, join(claudePluginRoot, serverPath));

console.log(`Assembled Claude Code plugin ${manifest.version} at ${claudePluginRoot}.`);
