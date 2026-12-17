import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runClaudeCommand } from './claude/commands.js';
import { connectInstalledClaudeCodeService } from './service/installed.js';

const maxInputBytes = 1_048_576;

async function readHookInput(): Promise<unknown> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += bytes.length;
    if (length > maxInputBytes) {
      return null;
    }
    chunks.push(bytes);
  }
  try {
    return JSON.parse(Buffer.concat(chunks, length).toString('utf8')) as unknown;
  } catch {
    return null;
  }
}

const output = await runClaudeCommand({
  environment: process.env,
  moduleDir: dirname(fileURLToPath(import.meta.url)),
  platform: process.platform,
  hookInput: await readHookInput(),
  connect: connectInstalledClaudeCodeService,
});
if (output) {
  process.stdout.write(JSON.stringify(output));
}
