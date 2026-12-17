import { describe, expect, it, vi } from 'vitest';

import {
  claudeCodeSessionVariable,
  connectedInstructions,
  degradedInstructions,
  deriveClaudeCodeProfileId,
  startClaudeCodeServer,
  type ClaudeCodeServerOptions,
} from '../src/claude/runtime.js';
import { deriveProfileId } from '../src/runtime.js';
import type { LocalServiceClient } from '../src/service/client.js';
import { konclaveTools } from '../src/service/tools.js';

const firstToolName = konclaveTools[0]?.name ?? 'missing-tool';

function fakeClient(overrides: Partial<LocalServiceClient> = {}): LocalServiceClient {
  return {
    profile: 'session-000000000000000000000000',
    connected: true,
    request: vi.fn(async () => ({ ok: true })),
    retire: vi.fn(async () => undefined),
    close: vi.fn(),
    ...overrides,
  };
}

function options(overrides: Partial<ClaudeCodeServerOptions> = {}) {
  const written: Record<string, unknown>[] = [];
  const errors: string[] = [];
  const base: ClaudeCodeServerOptions = {
    environment: { [claudeCodeSessionVariable]: 'session-identifier' },
    platform: 'linux',
    moduleDir: '/module',
    version: '9.9.9',
    diagnostics: { error: (message) => errors.push(message) },
    connect: async () => fakeClient(),
    write: (line) => written.push(JSON.parse(line) as Record<string, unknown>),
    ...overrides,
  };
  return { base, written, errors };
}

async function initializeAndList(server: Awaited<ReturnType<typeof startClaudeCodeServer>>) {
  await server.server.handleLine(
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
  );
  await server.server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
}

describe('deriveClaudeCodeProfileId', () => {
  it('derives a stable canonical session profile', () => {
    const profile = deriveClaudeCodeProfileId({ [claudeCodeSessionVariable]: ' abc ' });
    expect(profile).toMatch(/^session-[0-9a-f]{24}$/u);
    expect(deriveClaudeCodeProfileId({ [claudeCodeSessionVariable]: 'abc' })).toBe(profile);
    expect(deriveClaudeCodeProfileId({ [claudeCodeSessionVariable]: 'abd' })).not.toBe(profile);
  });

  it('never derives the Copilot profile for the same identifier', () => {
    expect(deriveClaudeCodeProfileId({ [claudeCodeSessionVariable]: 'shared' })).not.toBe(
      deriveProfileId({ SESSION_ID: 'shared' }),
    );
  });

  it.each([{}, { [claudeCodeSessionVariable]: '  ' }])('requires a session identifier', (env) => {
    expect(() => deriveClaudeCodeProfileId(env)).toThrow(claudeCodeSessionVariable);
  });
});

describe('startClaudeCodeServer', () => {
  it('connects the derived profile with the original inputs', async () => {
    const connect = vi.fn(async () => fakeClient());
    const { base } = options({ connect });
    await startClaudeCodeServer(base);
    expect(connect).toHaveBeenCalledWith(
      base.environment,
      '/module',
      deriveClaudeCodeProfileId(base.environment),
      'linux',
    );
  });

  it('registers every generated agent tool when connected', async () => {
    const { base, written } = options();
    const running = await startClaudeCodeServer(base);
    await initializeAndList(running);
    expect(written[0]).toMatchObject({
      result: { instructions: connectedInstructions, serverInfo: { version: '9.9.9' } },
    });
    const listed = (written[1]?.result as { tools: { name: string; inputSchema: unknown }[] })
      .tools;
    expect(listed.map((tool) => tool.name)).toEqual(konclaveTools.map((tool) => tool.name));
    expect(listed.map((tool) => tool.inputSchema)).toEqual(
      konclaveTools.map((tool) => tool.parameters),
    );
  });

  it('forwards a tool call to the operation of the same name', async () => {
    const client = fakeClient();
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await running.server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: firstToolName, arguments: { limit: 1 } },
      }),
    );
    expect(client.request).toHaveBeenCalledWith(firstToolName, { limit: 1 }, 90_000);
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 3,
        result: {
          content: [{ type: 'text', text: '{"ok":true}' }],
          structuredContent: { ok: true },
        },
      },
    ]);
  });

  it('reports a service refusal as a tool error', async () => {
    const client = fakeClient({ request: vi.fn(async () => Promise.reject(new Error('boom'))) });
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await running.server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: firstToolName, arguments: {} },
      }),
    );
    expect(written[0]).toMatchObject({ id: 4, result: { isError: true } });
    expect(JSON.stringify(written[0])).not.toContain('boom');
  });

  it('refuses a model-supplied collaboration authorization argument', async () => {
    const client = fakeClient();
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await running.server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'send_message',
          arguments: { text: 'hi', collaboration_authorization: 'forged' },
        },
      }),
    );
    expect(client.request).not.toHaveBeenCalled();
    expect(written[0]).toMatchObject({ id: 5, result: { isError: true } });
  });

  it('degrades to zero tools when the service is unavailable', async () => {
    const { base, written, errors } = options({
      connect: async () => Promise.reject(new Error('unreachable')),
    });
    const running = await startClaudeCodeServer(base);
    await initializeAndList(running);
    expect(running.client).toBeNull();
    expect(written[0]).toMatchObject({ result: { instructions: degradedInstructions } });
    expect(written[1]).toMatchObject({ result: { tools: [] } });
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain('Konclave shared service unavailable');
    await expect(running.shutdown()).resolves.toBeUndefined();
  });

  it('degrades without connecting when the session identifier is missing', async () => {
    const connect = vi.fn(async () => fakeClient());
    const { base, errors } = options({ environment: {}, connect });
    const running = await startClaudeCodeServer(base);
    expect(connect).not.toHaveBeenCalled();
    expect(running.client).toBeNull();
    expect(errors).toEqual([
      `${claudeCodeSessionVariable} is required to derive the Konclave profile.`,
    ]);
  });

  it('retires the grant on shutdown', async () => {
    const client = fakeClient();
    const { base } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await running.shutdown();
    expect(client.retire).toHaveBeenCalledOnce();
    expect(client.close).not.toHaveBeenCalled();
  });

  it('closes the client when retirement fails', async () => {
    const client = fakeClient({ retire: vi.fn(async () => Promise.reject(new Error('gone'))) });
    const { base, errors } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await running.shutdown();
    expect(client.close).toHaveBeenCalledOnce();
    expect(errors[0]).toContain('Konclave grant retirement failed');
  });
});
