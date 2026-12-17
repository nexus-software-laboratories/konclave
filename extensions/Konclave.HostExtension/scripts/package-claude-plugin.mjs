/**
 * Assembles the Claude Code plugin directory from the compiled MCP server bundle.
 *
 * The manifest is derived from plugin.json so name, version, and provenance fields
 * cannot drift from the Copilot plugin. Load the result for one session with
 * `claude --plugin-dir build/claude-plugin/konclave`.
 */
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { zipSync } from 'fflate';

import {
  buildExtensionPath,
  claudePluginArchivePaths,
  claudePluginRoot,
  fixedMtime,
  getClaudeArchivePath,
} from './package-contract.mjs';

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
  // `/konclave` answers with a blocking decision, so Claude Code shows the output and
  // never starts a model turn. The server refuses the endpoint when the model calls it.
  UserPromptExpansion: [
    {
      hooks: [
        {
          type: 'mcp_tool',
          server: hookServer,
          tool: 'konclave_hook_command',
          input: {
            command_name: '${command_name}',
            command_args: '${command_args}',
            command_source: '${command_source}',
          },
        },
      ],
    },
  ],
};

// A skill rather than a command file: plugin skills resolve by their short name, so
// `/konclave` works. The body reaches the model only if the expansion hook is not running.
const commandMarkdown = `---
name: konclave
description: Run a deterministic Konclave command (status, identity, conversations, pairing, mute, policy)
argument-hint: <command> [arguments]
disable-model-invocation: true
---
The Konclave command hook is not active in this session, so \`/konclave\` did not run.
Do not run any tool or take any other action. Tell the user that \`/konclave\` needs the
Konclave plugin's hooks to be enabled.
`;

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
mkdirSync(join(claudePluginRoot, 'skills', 'konclave'), { recursive: true });
writeFileSync(join(claudePluginRoot, 'skills', 'konclave', 'SKILL.md'), commandMarkdown);

// The release archive holds exactly the assembled files with a fixed timestamp, so the
// same sources always produce the same bytes.
const archivePath = getClaudeArchivePath(source);
mkdirSync(dirname(archivePath), { recursive: true });
writeFileSync(
  archivePath,
  zipSync(
    Object.fromEntries(
      claudePluginArchivePaths.map((path) => [
        path,
        [readFileSync(join(claudePluginRoot, ...path.split('/'))), { mtime: fixedMtime }],
      ]),
    ),
    { level: 9 },
  ),
);

console.log(`Assembled Claude Code plugin ${manifest.version} at ${claudePluginRoot}.`);
console.log(`Packaged ${archivePath}`);
