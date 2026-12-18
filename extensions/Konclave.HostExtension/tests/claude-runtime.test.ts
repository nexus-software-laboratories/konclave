import { describe, expect, it, vi } from 'vitest';

import { hookToolNames } from '../src/claude/hooks.js';
import {
  claudeCodeSessionVariable,
  type ClaudeCodeDelivery,
  type ClaudeCodeDeliveryInput,
  connectedInstructions,
  degradedInstructions,
  deriveClaudeCodeProfileId,
  claudeTurnCallbacks,
  startClaudeCodeServer,
  startServiceDelivery,
  type ClaudeCodeServerOptions,
} from '../src/claude/runtime.js';
import { collaborationTurnTokenLabel } from '../src/collaboration-contract.js';
import { deriveProfileId } from '../src/runtime.js';
import type { LocalServiceClient } from '../src/service/client.js';
import { konclaveTools } from '../src/service/tools.js';

const firstToolName = konclaveTools[0]?.name ?? 'missing-tool';
const hookNames = Object.values(hookToolNames);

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

/** Service calls other than the session's background discovery traffic. */
function gatedCalls(request: unknown): unknown[][] {
  return vi
    .mocked(request as (operation: string) => unknown)
    .mock.calls.filter(([operation]) => !operation.startsWith('discovery.'));
}

function options(overrides: Partial<ClaudeCodeServerOptions> = {}) {
  const written: Record<string, unknown>[] = [];
  const errors: string[] = [];
  const delivery: ClaudeCodeDelivery & { input?: ClaudeCodeDeliveryInput } = {
    markIdle: vi.fn(),
    markActive: vi.fn(),
    stop: vi.fn(),
  };
  const base: ClaudeCodeServerOptions = {
    environment: { [claudeCodeSessionVariable]: 'session-identifier' },
    platform: 'linux',
    moduleDir: '/module',
    version: '9.9.9',
    diagnostics: { error: (message) => errors.push(message) },
    connect: async () => fakeClient(),
    write: (line) => written.push(JSON.parse(line) as Record<string, unknown>),
    startDelivery: (input) => {
      delivery.input = input;
      return delivery;
    },
    ...overrides,
  };
  return { base, written, errors, delivery };
}

async function callTool(
  running: Awaited<ReturnType<typeof startClaudeCodeServer>>,
  id: number,
  name: string,
  args: Record<string, unknown>,
) {
  await running.server.handleLine(
    JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
  );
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

  it('registers every generated agent tool and the hook endpoints when connected', async () => {
    const { base, written } = options();
    const running = await startClaudeCodeServer(base);
    await initializeAndList(running);
    expect(written[0]).toMatchObject({
      result: {
        instructions: connectedInstructions,
        serverInfo: { version: '9.9.9' },
        capabilities: { tools: {}, experimental: { 'claude/channel': {} } },
      },
    });
    const listed = (
      written[1]?.result as {
        tools: { name: string; inputSchema: unknown; _meta?: Record<string, unknown> }[];
      }
    ).tools;
    expect(listed.map((tool) => tool.name)).toEqual([
      ...konclaveTools.map((tool) => tool.name),
      ...hookNames,
    ]);
    expect(listed.slice(0, konclaveTools.length).map((tool) => tool.inputSchema)).toEqual(
      konclaveTools.map((tool) => tool.parameters),
    );
    expect(listed.filter((tool) => tool._meta?.['anthropic/alwaysLoad'] === true)).toEqual([
      expect.objectContaining({ name: 'send_message' }),
    ]);
  });

  it('keeps a session idle across /konclave commands outside a model turn', async () => {
    const request = vi.fn(async (operation: string) =>
      operation === 'discovery.offers' ? { offers: [] } : { ok: true },
    );
    const { base, delivery } = options({ connect: async () => fakeClient({ request }) });
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: '/konclave:konclave wake all' });
    await callTool(running, 5, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    });
    expect(delivery.markActive).not.toHaveBeenCalled();
    expect(delivery.markIdle).toHaveBeenCalledOnce();
    expect(request).not.toHaveBeenCalledWith('discovery.state', { state: 'busy' });
    await running.shutdown();
  });

  it('leaves a running model turn to its own Stop hook', async () => {
    const { base, delivery } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: 'work on it' });
    await callTool(running, 5, hookToolNames.prompt, { prompt: '/konclave status' });
    await callTool(running, 6, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    });
    expect(delivery.markActive).toHaveBeenCalledOnce();
    expect(delivery.markIdle).not.toHaveBeenCalled();
    await callTool(running, 7, hookToolNames.stop, {});
    expect(delivery.markIdle).toHaveBeenCalledOnce();
    await running.shutdown();
  });

  it('counts a /konclave prompt as a model turn when its expansion is not blocked', async () => {
    const { base, delivery } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: '/konclave status' });
    expect(delivery.markActive).not.toHaveBeenCalled();
    await callTool(running, 5, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'status',
      command_source: 'user',
    });
    expect(delivery.markActive).toHaveBeenCalledOnce();
    expect(delivery.markIdle).not.toHaveBeenCalled();
    await running.shutdown();
  });

  it('ignores an expansion that follows an ordinary prompt', async () => {
    const { base, delivery } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: '/konclave status' });
    await callTool(running, 5, hookToolNames.prompt, { prompt: 'work on it' });
    await callTool(running, 6, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    });
    expect(delivery.markActive).toHaveBeenCalledOnce();
    expect(delivery.markIdle).not.toHaveBeenCalled();
    await running.shutdown();
  });

  it('treats an expansion it does not handle as no command', async () => {
    const { base, delivery } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: 'first' });
    await callTool(running, 5, hookToolNames.stop, {});
    await callTool(running, 6, hookToolNames.command, {
      command_name: 'other:other',
      command_args: '',
      command_source: 'plugin',
    });
    expect(delivery.markIdle).toHaveBeenCalledOnce();
    await running.shutdown();
  });

  it('starts delivery only after a prompt hook proves the hooks are live', async () => {
    const startDelivery = vi.fn();
    const { base } = options({ startDelivery });
    const running = await startClaudeCodeServer(base);
    await running.server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    );
    await callTool(running, 5, hookToolNames.stop, {});
    expect(startDelivery).not.toHaveBeenCalled();
  });

  it('delivers through the channel and tracks session activity from hooks', async () => {
    const { base, written, delivery } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 4, hookToolNames.prompt, { prompt: 'first' });
    expect(delivery.markActive).toHaveBeenCalledOnce();

    const sessionId = await delivery.input?.session.send({
      prompt: 'Konclave delivered 1 event',
      mode: 'enqueue',
    });
    expect(sessionId).toEqual(expect.any(String));
    expect(written.at(-1)).toEqual({
      jsonrpc: '2.0',
      method: 'notifications/claude/channel',
      params: { content: 'Konclave delivered 1 event', meta: { kind: 'konclave_delivery' } },
    });

    await callTool(running, 6, hookToolNames.prompt, { prompt: 'hello' });
    expect(delivery.markActive).toHaveBeenCalledTimes(2);
    await callTool(running, 7, hookToolNames.stop, {});
    expect(delivery.markIdle).toHaveBeenCalledOnce();

    await running.shutdown();
    expect(delivery.stop).toHaveBeenCalledOnce();
  });

  it('stops delivering for the session after an undelivered turn', async () => {
    const startDelivery = vi.fn();
    const { base, errors, delivery } = options();
    const running = await startClaudeCodeServer({
      ...base,
      startDelivery: (input) => {
        startDelivery();
        return base.startDelivery?.(input) ?? delivery;
      },
    });
    await callTool(running, 4, hookToolNames.prompt, { prompt: 'first' });
    delivery.input?.onUndelivered();
    delivery.input?.onUndelivered();
    expect(delivery.stop).toHaveBeenCalledOnce();
    expect(errors).toEqual([expect.stringContaining('stopped automatic delivery')]);
    await callTool(running, 5, hookToolNames.prompt, { prompt: 'again' });
    expect(startDelivery).toHaveBeenCalledOnce();
  });

  it('registers the session for local discovery under its project directory name', async () => {
    const client = fakeClient();
    const { base } = options({
      connect: async () => client,
      environment: {
        [claudeCodeSessionVariable]: 'session-identifier',
        CLAUDE_PROJECT_DIR: '/work/api-server',
      },
    });
    await startClaudeCodeServer(base);
    await vi.waitFor(() =>
      expect(client.request).toHaveBeenCalledWith('discovery.register', {
        label: 'api-server',
        workspace: expect.stringContaining('api-server'),
      }),
    );
  });

  it('reports busy and idle and shows local offers with the next /konclave', async () => {
    const offer = {
      offerId: 'bb'.repeat(16),
      from: { handle: 'cc'.repeat(16), harness: 'copilot', label: 'api', state: 'idle' },
      expiresInMilliseconds: 60_000,
      decision: 'prompt',
    };
    const request = vi.fn(async (operation: string) =>
      operation === 'discovery.offers' ? { offers: [offer] } : {},
    );
    const client = fakeClient({ request: request as unknown as LocalServiceClient['request'] });
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await vi.waitFor(() => expect(request).toHaveBeenCalledWith('discovery.offers', {}));

    await callTool(running, 4, hookToolNames.prompt, { prompt: 'work' });
    await vi.waitFor(() =>
      expect(request).toHaveBeenCalledWith('discovery.state', { state: 'busy' }),
    );
    await callTool(running, 5, hookToolNames.stop, {});
    await vi.waitFor(() =>
      expect(request).toHaveBeenLastCalledWith('discovery.state', { state: 'idle' }),
    );

    await callTool(running, 6, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    });
    const reply = written.find((message) => message.id === 6) as {
      result: { structuredContent: { reason: string } };
    };
    expect(reply.result.structuredContent.reason).toContain(
      `api (copilot) offered to connect; accept with /konclave offers accept ${'bb'.repeat(16)}`,
    );
    await running.shutdown();
  });

  it('runs the accept command for an offer that local-auto-accept covers', async () => {
    const offerId = 'dd'.repeat(16);
    const request = vi.fn(async (operation: string) => {
      if (operation === 'discovery.offers') {
        return {
          offers: [
            {
              offerId,
              from: { handle: 'cc'.repeat(16), harness: 'copilot', label: 'api', state: 'idle' },
              expiresInMilliseconds: 60_000,
              decision: 'accept',
            },
          ],
        };
      }
      return {};
    });
    const client = fakeClient({ request: request as unknown as LocalServiceClient['request'] });
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    // The accept command registers again before it checks authorization.
    await vi.waitFor(() =>
      expect(
        request.mock.calls.filter(([operation]) => operation === 'discovery.register'),
      ).toHaveLength(2),
    );
    await new Promise((resolve) => setImmediate(resolve));
    await callTool(running, 6, hookToolNames.command, {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    });
    const reply = written.find((message) => message.id === 6) as {
      result: { structuredContent: { reason: string } };
    };
    // The fake service reports no AccountTrusted evidence, so the accept fails closed.
    expect(reply.result.structuredContent.reason).toMatch(
      /Output from an earlier \/konclave command:\nkonclave: /,
    );
    expect(request).not.toHaveBeenCalledWith('discovery.accept', expect.anything());
    await running.shutdown();
  });

  it('leaves tools to native permissions outside a collaboration turn', async () => {
    const client = fakeClient();
    const { base, written } = options({ connect: async () => client });
    const running = await startClaudeCodeServer(base);
    await callTool(running, 8, hookToolNames.preTool, {
      tool_name: 'Bash',
      tool_input: '{"command":"ls"}',
      agent_id: '',
    });
    expect(gatedCalls(client.request)).toEqual([]);
    expect(written[0]).toMatchObject({ id: 8, result: { structuredContent: {} } });
  });

  it('denies a direct call to a hook endpoint', async () => {
    const { base, written } = options();
    const running = await startClaudeCodeServer(base);
    await callTool(running, 9, hookToolNames.preTool, {
      tool_name: `mcp__plugin_konclave_konclave__${hookToolNames.prompt}`,
      tool_input: '{}',
      agent_id: '',
    });
    expect(written[0]).toMatchObject({
      id: 9,
      result: {
        structuredContent: { hookSpecificOutput: { permissionDecision: 'deny' } },
      },
    });
  });

  it.each([
    ['connected', async () => fakeClient()],
    [
      'degraded',
      async () => {
        throw new Error('down');
      },
    ],
  ])('answers /konclave from the hook and refuses the model (%s)', async (_label, connect) => {
    const { base, written } = options({ connect });
    const running = await startClaudeCodeServer(base);
    const args = {
      command_name: 'konclave:konclave',
      command_args: 'help',
      command_source: 'plugin',
    };
    await callTool(running, 8, hookToolNames.command, args);
    await running.server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: {
          name: hookToolNames.command,
          arguments: args,
          _meta: { 'claudecode/toolUseId': 'toolu_model' },
        },
      }),
    );
    const hookReply = written.find((message) => message.id === 8) as {
      result: { structuredContent: { decision: string; reason: string } };
    };
    expect(hookReply.result.structuredContent.decision).toBe('block');
    expect(hookReply.result.structuredContent.reason).toContain('Konclave commands');
    expect(written.find((message) => message.id === 9)).toMatchObject({
      result: { isError: true },
    });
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
    expect(gatedCalls(client.request)).toEqual([]);
    expect(written[0]).toMatchObject({ id: 5, result: { isError: true } });
  });

  it('degrades to inert hook endpoints when the service is unavailable', async () => {
    const { base, written, errors } = options({
      connect: async () => Promise.reject(new Error('unreachable')),
    });
    const running = await startClaudeCodeServer(base);
    await initializeAndList(running);
    expect(running.client).toBeNull();
    expect(written[0]).toMatchObject({ result: { instructions: degradedInstructions } });
    expect(written[0]).not.toMatchObject({ result: { capabilities: { experimental: {} } } });
    const listed = (written[1]?.result as { tools: { name: string }[] }).tools;
    expect(listed.map((tool) => tool.name)).toEqual(hookNames);
    await callTool(running, 10, hookToolNames.preTool, { tool_name: 'Bash', tool_input: '{}' });
    expect(written[2]).toMatchObject({ id: 10, result: { structuredContent: {} } });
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
    expect(errors).toContainEqual(expect.stringContaining('Konclave grant retirement failed'));
  });

  describe('during an authorized turn', () => {
    const conversation = '11'.repeat(32);
    const requestMessageId = '66'.repeat(16);
    const messageId = '77'.repeat(16);
    const turnToken = '33'.repeat(16);
    const replyAuthorization = '44'.repeat(16);

    async function activeTurn(request: LocalServiceClient['request'], workAllowed = false) {
      const client = fakeClient({ request });
      const harnessOptions = options({ connect: async () => client });
      const running = await startClaudeCodeServer(harnessOptions.base);
      await callTool(running, 19, hookToolNames.prompt, { prompt: 'arm' });
      harnessOptions.delivery.input?.gate.activate({
        conversation,
        policyDigest: '22'.repeat(32),
        policyName: 'contract-alignment',
        requestMessageId,
        attempt: 1,
        turnToken,
        workAllowed,
      });
      await callTool(running, 20, hookToolNames.prompt, {
        prompt: `<channel source="konclave" kind="konclave_delivery">\nKonclave delivered 1 update\n${collaborationTurnTokenLabel}: ${turnToken}\n</channel>`,
      });
      harnessOptions.written.length = 0;
      return { client, running, ...harnessOptions };
    }

    it('attaches the reply reference and one-use authorization to an approved send', async () => {
      const request = vi.fn(async (operation: string) =>
        operation === 'send_message'
          ? { sent: true }
          : { decision: 'allow', reason: null, authorization: replyAuthorization },
      );
      const { running, written } = await activeTurn(request);
      const send = { conversation_id: conversation, message_id: messageId, text: 'done' };
      await callTool(running, 21, hookToolNames.preTool, {
        tool_name: 'mcp__plugin_konclave_konclave__send_message',
        tool_input: JSON.stringify(send),
        agent_id: '',
      });
      expect(written[0]).toMatchObject({
        id: 21,
        result: { structuredContent: { hookSpecificOutput: { hookEventName: 'PreToolUse' } } },
      });
      expect(JSON.stringify(written[0])).not.toContain('"deny"');
      await callTool(running, 22, 'send_message', send);
      expect(request).toHaveBeenLastCalledWith(
        'send_message',
        {
          ...send,
          reply_to_message_id: requestMessageId,
          collaboration_authorization: replyAuthorization,
        },
        expect.any(Number),
      );
    });

    it('denies a tool the reply-only turn does not map', async () => {
      const request = vi.fn(async () => ({ decision: 'allow' }));
      const { running, written } = await activeTurn(request);
      await callTool(running, 23, hookToolNames.preTool, {
        tool_name: 'Bash',
        tool_input: '{"command":"ls"}',
        agent_id: '',
      });
      expect(gatedCalls(request)).toEqual([]);
      expect(written[0]).toMatchObject({
        result: { structuredContent: { hookSpecificOutput: { permissionDecision: 'deny' } } },
      });
    });

    it('denies descendant agents and unparsable hook input', async () => {
      const { running, written } = await activeTurn(
        vi.fn(async () => ({ decision: 'allow' })),
        true,
      );
      await callTool(running, 24, hookToolNames.preTool, {
        tool_name: 'Bash',
        tool_input: '{}',
        agent_id: 'agent-1',
      });
      await callTool(running, 25, hookToolNames.preTool, {});
      for (const result of written) {
        expect(result).toMatchObject({
          result: { structuredContent: { hookSpecificOutput: { permissionDecision: 'deny' } } },
        });
      }
    });
  });
});

describe('startServiceDelivery', () => {
  it('reports delivery failures and stops the claim loop', async () => {
    const errors: string[] = [];
    const client = fakeClient({ request: vi.fn(async () => Promise.reject(new Error('down'))) });
    const delivery = startServiceDelivery({
      client,
      session: { send: vi.fn(async () => 'id') },
      gate: {
        authorizeTurn: vi.fn(async () => null),
        completeTurn: vi.fn(async () => 'completed-no-response' as const),
        canCompleteTurn: () => false,
        activate: vi.fn(),
        clear: vi.fn(),
      } as unknown as ClaudeCodeDeliveryInput['gate'],
      diagnostics: { error: (message) => errors.push(message) },
      onUndelivered: vi.fn(),
    });
    delivery.markActive();
    delivery.markIdle();
    await new Promise((resolve) => setTimeout(resolve, 20));
    delivery.stop();
    expect(client.request).toHaveBeenCalled();
  });
});

describe('claudeTurnCallbacks', () => {
  const authorization = {
    conversation: '11'.repeat(32),
    policyDigest: '22'.repeat(32),
    policyName: 'contract-alignment',
    requestMessageId: '66'.repeat(16),
    attempt: 1,
    turnToken: '33'.repeat(16),
  };

  function gate(started: boolean) {
    return {
      authorizeTurn: vi.fn(async () => null),
      completeTurn: vi.fn(async () => 'completed-response' as const),
      canCompleteTurn: vi.fn(() => started),
      activate: vi.fn(),
      clear: vi.fn(),
    } as unknown as ClaudeCodeDeliveryInput['gate'];
  }

  it('completes a turn whose prompt started', async () => {
    const started = gate(true);
    const onUndelivered = vi.fn();
    await expect(
      claudeTurnCallbacks(started, onUndelivered).completeAuthorizedTurn(authorization),
    ).resolves.toBe('completed-response');
    expect(onUndelivered).not.toHaveBeenCalled();
  });

  it('refuses to complete a turn whose prompt never started', async () => {
    const unstarted = gate(false);
    const onUndelivered = vi.fn();
    await expect(
      claudeTurnCallbacks(unstarted, onUndelivered).completeAuthorizedTurn(authorization),
    ).rejects.toThrow('did not start');
    expect(onUndelivered).toHaveBeenCalledOnce();
    expect(unstarted.completeTurn).not.toHaveBeenCalled();
  });
});
