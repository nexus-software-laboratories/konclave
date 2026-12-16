import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import pluginManifest from '../plugin.json';
import { createLineReader } from './claude/mcp-server.js';
import { startClaudeCodeServer } from './claude/runtime.js';
import { connectInstalledClaudeCodeService } from './service/installed.js';

// Claude Code starts this process once per session and speaks MCP over stdio; stdout
// carries protocol messages only, so diagnostics go to stderr.
const diagnostics = {
  error(message: string) {
    process.stderr.write(`${message}\n`);
  },
};

const running = await startClaudeCodeServer({
  environment: process.env,
  platform: process.platform,
  moduleDir: dirname(fileURLToPath(import.meta.url)),
  version: pluginManifest.version,
  diagnostics,
  connect: connectInstalledClaudeCodeService,
  write(line) {
    process.stdout.write(`${line}\n`);
  },
});

const reader = createLineReader(
  (line) => {
    running.server.handleLine(line).catch((error: unknown) => {
      diagnostics.error(
        `Konclave MCP request failed: ${error instanceof Error ? error.name : 'unknown error'}`,
      );
    });
  },
  () => running.server.rejectOversizedLine(),
);

let stopping = false;
const stop = () => {
  if (stopping) {
    return;
  }
  stopping = true;
  process.stdin.pause();
  void running.shutdown();
};

process.stdin.on('data', (chunk: Buffer) => reader.push(chunk));
process.stdin.on('end', stop);
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
