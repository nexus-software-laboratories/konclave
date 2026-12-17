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
