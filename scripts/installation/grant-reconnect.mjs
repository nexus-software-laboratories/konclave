import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const [installation, data] = process.argv.slice(2);
let client;

try {
  if (process.env.RUNNER_ENVIRONMENT !== 'github-hosted' || process.platform !== 'win32') {
    throw new Error('unsupported runner');
  }
  const moduleDir = join(installation, 'share', 'konclave', 'client');
  const { connectInstalledService } = await import(pathToFileURL(join(moduleDir, 'client.mjs')));
  client = await connectInstalledService(
    { KONCLAVE_SERVICE_CONFIG_FILE: join(data, 'service', 'konclave.service.json') },
    moduleDir,
    'session-000000000000000000000002',
  );
  const before = await client.request('get_identity', {});
  const commands = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = commands[Symbol.asyncIterator]();
  process.stdout.write('ready\n');
  const command = await lines.next();
  if (command.done || command.value !== 'verify') throw new Error('invalid command');
  const after = await client.request('get_identity', {});
  if (before.device_id !== after.device_id) throw new Error('identity changed');
  process.stdout.write('verified\n');
  const stop = await lines.next();
  if (stop.done || stop.value !== 'stop') throw new Error('invalid command');
  await client.retire();
  client = null;
  commands.close();
  process.stdout.write('retired\n');
} catch {
  client?.close();
  process.stdin.destroy();
  process.stderr.write('grant-reconnect-failed\n');
  process.exitCode = 1;
}
