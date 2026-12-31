import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { join } from 'node:path';
import {
  bootExtension,
  connectInstalledService,
  createDegradedExtensionJoinConfig,
  createExtensionJoinConfig,
  createProcessController,
  createStderrDiagnostics,
  deriveProfileId,
  type AssistantMessageEvent,
  type ExtensionSession,
  type JoinSessionConfig,
  type ProcessController,
  type SessionErrorEvent,
  type SessionIdleEvent,
  type SessionShutdownEvent,
  type ToolExecutionCompleteEvent,
} from '../src/runtime';
import type { LocalServiceClient } from '../src/service/client.js';

/** A connected client that answers nothing, so no test needs a real service. */
function stubClient(): LocalServiceClient {
  let rejectClaim: ((error: Error) => void) | undefined;
  const close = vi.fn(() => rejectClaim?.(new Error('closed')));
  return {
    profile: 'session-0123456789abcdef01234567',
    request: vi.fn((operation: string) => {
      if (operation === 'delivery.claim') {
        return new Promise<never>((_resolve, reject) => {
          rejectClaim = reject;
        });
      }
      if (operation === 'discovery.offers') {
        return Promise.resolve({ offers: [] });
      }
      return Promise.resolve({});
    }),
    retire: vi.fn(async () => close()),
    close,
    connected: true,
  };
}

function queuedDeliveryClient(): LocalServiceClient {
  let rejectClaim: ((error: Error) => void) | undefined;
  let claims = 0;
  const close = vi.fn(() => rejectClaim?.(new Error('closed')));
  return {
    profile: 'session-0123456789abcdef01234567',
    connected: true,
    retire: vi.fn(async () => close()),
    close,
    request: vi.fn(async (operation) => {
      if (operation !== 'delivery.claim') {
        return {};
      }
      claims += 1;
      if (claims === 1) {
        return {
          events: [
            {
              notificationId: '01'.repeat(16),
              leaseGeneration: 1,
              sequence: 1,
              conversation: '02'.repeat(32),
              sender: '03'.repeat(32),
              relayCursor: 1,
              payload: {
                kind: 'application_text',
                messageId: '04'.repeat(16),
                text: 'shared hello',
              },
            },
          ],
        };
      }
      return new Promise<never>((_resolve, reject) => {
        rejectClaim = reject;
      });
    }),
  };
}

function queuedDirectedRequestClient(workAllowed = false): LocalServiceClient {
  let rejectClaim: ((error: Error) => void) | undefined;
  let claims = 0;
  const close = vi.fn(() => rejectClaim?.(new Error('closed')));
  return {
    profile: 'session-0123456789abcdef01234567',
    connected: true,
    retire: vi.fn(async () => close()),
    close,
    request: vi.fn(async (operation) => {
      if (operation === 'delivery.claim') {
        claims += 1;
        if (claims === 1) {
          return {
            events: [
              {
                notificationId: '01'.repeat(16),
                leaseGeneration: 1,
                sequence: 1,
                conversation: '02'.repeat(32),
                sender: '03'.repeat(32),
                relayCursor: 1,
                payload: {
                  kind: 'directed_request',
                  messageId: '04'.repeat(16),
                  targetDeviceId: '05'.repeat(32),
                  text: 'confirm the contract',
                },
              },
            ],
          };
        }
        return new Promise<never>((_resolve, reject) => {
          rejectClaim = reject;
        });
      }
      if (operation === 'collaboration.turn.authorize') {
        return {
          outcome: 'authorized',
          reason: null,
          policyDigest: '06'.repeat(32),
          policyName: 'request-reply',
          requestMessageId: '04'.repeat(16),
          attempt: 1,
          workAllowed,
        };
      }
      if (operation === 'collaboration.action.evaluate') {
        return { decision: 'allow', authorization: '07'.repeat(16) };
      }
      if (operation === 'collaboration.turn.complete') {
        return { outcome: 'completed_no_response', changed: true };
      }
      return {};
    }),
  };
}

function requestCount(client: LocalServiceClient, operation: string): number {
  return vi.mocked(client.request).mock.calls.filter(([name]) => name === operation).length;
}

type EventHandlerMap = {
  'mcp.oauth_required': (event: unknown) => void;
  'user.message': (event: unknown) => void;
  'assistant.turn_start': (event: unknown) => void;
  'assistant.message': (event: AssistantMessageEvent) => void;
  'tool.execution_start': (event: unknown) => void;
  'tool.execution_complete': (event: ToolExecutionCompleteEvent) => void;
  'session.idle': (event: SessionIdleEvent) => void;
  'session.error': (event: SessionErrorEvent) => void;
  'session.shutdown': (event: SessionShutdownEvent) => void;
};

class FakeProcessController implements ProcessController {
  exitCode: number | null = null;
  private readonly handlers = new Map<string, Set<() => void>>();

  onSignal(signal: 'SIGINT' | 'SIGTERM', handler: () => void): void {
    if (!this.handlers.has(signal)) {
      this.handlers.set(signal, new Set());
    }

    this.handlers.get(signal)?.add(handler);
  }

  offSignal(signal: 'SIGINT' | 'SIGTERM', handler: () => void): void {
    this.handlers.get(signal)?.delete(handler);
    if (this.handlers.get(signal)?.size === 0) {
      this.handlers.delete(signal);
    }
  }

  setExitCode(code: number): void {
    this.exitCode = code;
  }

  emit(signal: 'SIGINT' | 'SIGTERM'): void {
    for (const handler of [...(this.handlers.get(signal) ?? [])]) {
      handler();
    }
  }

  get registeredSignals(): string[] {
    return [...this.handlers.keys()].sort();
  }
}

function createSessionMock(options: { deferToolInitialization?: boolean } = {}) {
  const handlers = new Map<keyof EventHandlerMap, unknown>();
  const unsubscribeMocks: Partial<Record<keyof EventHandlerMap, ReturnType<typeof vi.fn>>> = {};
  const send = vi.fn().mockResolvedValue('message-1');
  const rpcSend = vi.fn().mockResolvedValue({ messageId: 'message-1' });
  let releaseToolInitialization = () => {};
  const toolInitialization = options.deferToolInitialization
    ? new Promise<void>((resolve) => {
        releaseToolInitialization = resolve;
      })
    : Promise.resolve();
  const initializeTools = vi.fn(() => toolInitialization);
  const log = vi.fn().mockResolvedValue(undefined);
  const disconnect = vi.fn().mockResolvedValue(undefined);

  const session: ExtensionSession = {
    disconnect,
    log,
    rpc: { send: rpcSend, tools: { initializeAndValidate: initializeTools } },
    send,
    on(eventType, handler) {
      handlers.set(eventType as keyof EventHandlerMap, handler);
      const unsubscribe = vi.fn(() => {
        handlers.delete(eventType as keyof EventHandlerMap);
      });
      unsubscribeMocks[eventType as keyof EventHandlerMap] = unsubscribe;
      return unsubscribe;
    },
  };

  return {
    handlers,
    disconnect,
    initializeTools,
    log,
    releaseToolInitialization,
    rpcSend,
    send,
    session,
    toolInitialization,
    unsubscribeMocks,
    emit<K extends keyof EventHandlerMap>(eventType: K, event: Parameters<EventHandlerMap[K]>[0]) {
      const handler = handlers.get(eventType) as
        ((value: Parameters<EventHandlerMap[K]>[0]) => void) | undefined;
      handler?.(event);
    },
  };
}

function createDiagnosticsRecorder() {
  const stdout = vi.fn();
  const stderr = vi.fn();

  return {
    diagnostics: {
      error(message: string) {
        stderr(message);
      },
    },
    stderr,
    stdout,
  };
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubEnv('SESSION_ID', 'foreground-session-123');
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('bootExtension', () => {
  it('finishes importing before service readiness or hook approval and attaches only once', async () => {
    const client = stubClient();
    const session = createSessionMock();
    let connected = () => {};
    const connection = new Promise<LocalServiceClient>((resolve) => {
      connected = () => resolve(client);
    });
    let approve = () => {};
    const permission = new Promise<ExtensionSession>((resolve) => {
      approve = () => resolve(session.session);
    });
    const joinSession = vi.fn((_config: JoinSessionConfig) => permission);
    const connect = vi.fn(() => connection);
    vi.resetModules();
    vi.doMock('@github/copilot-sdk/extension', () => ({ joinSession }));
    vi.doMock('../src/service/installed.js', () => ({
      connectInstalledService: connect,
    }));
    let imported = false;
    const loading = import('../src/extension.js').then(() => {
      imported = true;
    });
    try {
      await vi.waitFor(() => expect(imported).toBe(true));
      expect(connect).toHaveBeenCalledTimes(1);
      expect(joinSession).not.toHaveBeenCalled();
      connected();
      await vi.waitFor(() => expect(joinSession).toHaveBeenCalledTimes(1));
      const config = joinSession.mock.calls[0]?.[0];
      expect(config?.hooks.onPreToolUse).toBeTypeOf('function');
      expect(config?.onMcpAuthRequest).toBeUndefined();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(client.request).not.toHaveBeenCalled();
      approve();
      await vi.waitFor(() => expect(requestCount(client, 'delivery.claim')).toBe(1));
      expect(joinSession).toHaveBeenCalledTimes(1);
    } finally {
      connected();
      approve();
      await loading;
      session.emit('session.shutdown', { data: {} });
      vi.doUnmock('@github/copilot-sdk/extension');
      vi.doUnmock('../src/service/installed.js');
      vi.resetModules();
    }
    expect(client.retire).toHaveBeenCalledTimes(1);
  });

  it('keeps a resumed session attached across unrelated OAuth and a failed claim', async () => {
    const client = stubClient();
    vi.mocked(client.request).mockRejectedValueOnce(new Error('claim transport unavailable'));
    const session = createSessionMock();
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const joinSession = vi.fn(async () => session.session);
    const controller = await bootExtension({
      connect: async () => client,
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
    });

    session.emit('mcp.oauth_required', { data: { serverName: 'unrelated' } });
    await vi.advanceTimersByTimeAsync(0);
    expect(diagnostics.stderr).toHaveBeenCalledWith(
      expect.stringContaining('claim transport failed'),
    );
    expect(requestCount(client, 'delivery.claim')).toBe(1);
    session.emit('session.idle', { data: {}, timestamp: '2026-08-16T00:00:00.000Z' });
    expect(controller?.state.lastIdleAt).toBe('2026-08-16T00:00:00.000Z');
    await vi.advanceTimersByTimeAsync(5_000);
    expect(requestCount(client, 'delivery.claim')).toBe(2);
    expect(joinSession).toHaveBeenCalledTimes(1);
    expect(processController.exitCode).toBeNull();
    expect(session.disconnect).not.toHaveBeenCalled();
    controller?.dispose();
    expect(client.retire).toHaveBeenCalledTimes(1);
  });

  it('fails before connecting when the installed sidecar is absent', async () => {
    await expect(
      connectInstalledService(
        { KONCLAVE_SERVICE_CONFIG_FILE: join(process.cwd(), 'missing-service-config.json') },
        process.cwd(),
        'session-test',
        'win32',
      ),
    ).rejects.toThrow('service configuration is not installed');
  });

  it('joins as a thin client and declares no session-scoped process', () => {
    const client = stubClient();
    const config = createExtensionJoinConfig(client, { write: () => {} });

    // The supported path owns no child: no MCP server, no command, no environment
    // carrying a daemon path, profile root, or key file.
    expect(config.mcpServers).toEqual({});
    expect(config.hooks).toEqual({});
    const serialized = JSON.stringify({
      mcpServers: config.mcpServers,
      hooks: config.hooks,
      tools: config.tools.map((tool) => tool.name),
      commands: config.commands.map((command) => command.name),
    });
    expect(serialized).not.toContain('KonclaveLocalDaemon');
    expect(serialized).not.toContain('KONCLAVE_');
    expect(config.tools.length).toBeGreaterThan(0);
    expect(config.commands.map((command) => command.name)).toEqual(['konclave']);
  });

  it('reuses one durable profile across reloads and refuses an unknown session', () => {
    const first = deriveProfileId({ SESSION_ID: 'session-a' });
    expect(deriveProfileId({ SESSION_ID: 'session-a' })).toBe(first);
    expect(deriveProfileId({ SESSION_ID: 'session-b' })).not.toBe(first);
    expect(first).toMatch(/^session-[0-9a-f]{24}$/);
    expect(() => deriveProfileId({})).toThrow();
  });

  it('registers only repair guidance when the shared service is unavailable', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const joinSession = vi.fn(async (_config: JoinSessionConfig) => sessionMock.session);

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
      environment: { SESSION_ID: 'session-a' },
      connect: async () => {
        throw new Error('endpoint unavailable');
      },
    });

    expect(controller).not.toBeNull();
    expect(joinSession).toHaveBeenCalledTimes(1);
    expect(processController.exitCode).toBeNull();
    const joined = joinSession.mock.calls[0]?.[0];
    if (!joined) {
      throw new Error('degraded extension did not join the session');
    }
    expect(joined.tools).toEqual([]);
    expect(joined.hooks).toEqual({});
    expect(joined.mcpServers).toEqual({});
    expect(joined.commands.map((command) => command.name)).toEqual(['konclave']);
    await joined.commands[0]?.handler({
      sessionId: 'session-a',
      command: '/konclave status',
      commandName: 'konclave',
      args: 'status',
    });
    expect(sessionMock.log).toHaveBeenCalledWith(
      'Konclave native service is unavailable. Run the installed ' +
        '`Install-Konclave.ps1 -Action Status`, repair or update the native runtime, ' +
        'then restart Copilot. See ' +
        'https://github.com/nexus-software-laboratories/konclave/blob/main/docs/distribution/installation.md',
      { level: 'info' },
    );
    expect(diagnostics.stderr).toHaveBeenCalledWith(
      'Konclave shared service unavailable: Konclave local failure: stage=startup code=unclassified_failure. ' +
        'An interrupted request may have committed; reconcile using its original identifiers. ' +
        'Install or repair the native runtime, then restart Copilot. See ' +
        'https://github.com/nexus-software-laboratories/konclave/blob/main/docs/distribution/installation.md',
    );
    controller?.dispose();
  });

  it('fails when the degraded command session cannot join', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockRejectedValue(new Error('degraded join failed')),
      processController,
      environment: { SESSION_ID: 'session-a' },
      connect: async () => {
        throw new Error('endpoint unavailable');
      },
    });

    expect(controller).toBeNull();
    expect(processController.exitCode).toBe(1);
    expect(diagnostics.stderr).toHaveBeenNthCalledWith(
      2,
      'Konclave extension startup failed: degraded join failed',
    );
  });

  it('fails before joining when the host session identity is unavailable', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const joinSession = vi.fn();

    const controller = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
      environment: {},
      platform: 'linux',
    });

    expect(controller).toBeNull();
    expect(joinSession).not.toHaveBeenCalled();
    expect(processController.exitCode).toBe(1);
    expect(diagnostics.stderr).toHaveBeenCalledWith(
      'Konclave extension startup failed: SESSION_ID is required to derive the Konclave profile.',
    );
  });

  it('builds a degraded session with no authority-bearing surfaces', () => {
    const output = { write: vi.fn() };
    const config = createDegradedExtensionJoinConfig(output);

    expect(config.tools).toEqual([]);
    expect(config.hooks).toEqual({});
    expect(config.mcpServers).toEqual({});
    expect(config.commands.map((command) => command.name)).toEqual(['konclave']);
  });

  it('joins the foreground session with the safe default config and cleans up handlers', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const joinSession = vi.fn(async (_config: JoinSessionConfig) => sessionMock.session);
    const client = stubClient();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
      connect: async () => client,
    });

    expect(controller).not.toBeNull();
    expect(joinSession).toHaveBeenCalledTimes(1);
    const joined = joinSession.mock.calls[0]?.[0];
    if (!joined) {
      throw new Error('extension did not join the session');
    }
    expect(joined.mcpServers).toEqual({});
    expect(joined.tools.length).toBeGreaterThan(0);
    expect(joined.hooks.onPreToolUse).toEqual(expect.any(Function));
    expect([...sessionMock.handlers.keys()].sort()).toEqual([
      'assistant.message',
      'assistant.turn_start',
      'session.error',
      'session.idle',
      'session.shutdown',
      'tool.execution_complete',
      'tool.execution_start',
      'user.message',
    ]);
    expect(processController.registeredSignals).toEqual(['SIGINT', 'SIGTERM']);

    sessionMock.emit('assistant.message', { data: { messageId: 'assistant-1' } });
    sessionMock.emit('tool.execution_complete', {
      data: { success: true, toolCallId: 'tool-1', toolName: 'view' },
    });
    sessionMock.emit('session.idle', {
      data: { aborted: true },
      timestamp: '2026-08-16T00:00:00.000Z',
    });

    expect(controller?.state).toMatchObject({
      lastAssistantMessageId: 'assistant-1',
      lastToolCallId: 'tool-1',
      lastToolName: 'view',
      lastToolSucceeded: true,
      lastIdleAt: '2026-08-16T00:00:00.000Z',
      lastIdleWasAborted: true,
    });

    controller?.dispose();
    controller?.dispose();

    for (const unsubscribe of Object.values(sessionMock.unsubscribeMocks)) {
      expect(unsubscribe).toHaveBeenCalledTimes(1);
    }
    expect(processController.registeredSignals).toEqual([]);
  });

  it('reports busy and idle and shows local offers in the session timeline', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const sessionMock = createSessionMock();
    const joinSession = vi.fn(async (_config: JoinSessionConfig) => sessionMock.session);
    const client = stubClient();
    const offerId = 'bb'.repeat(16);
    vi.mocked(client.request).mockImplementation(((operation: string) => {
      if (operation === 'delivery.claim') {
        return new Promise<never>(() => undefined);
      }
      if (operation === 'discovery.offers') {
        return Promise.resolve({
          offers: [
            {
              offerId,
              from: {
                handle: 'cc'.repeat(16),
                harness: 'claude-code',
                label: 'docs',
                state: 'idle',
              },
              expiresInMilliseconds: 60_000,
              decision: 'prompt',
            },
          ],
        });
      }
      return Promise.resolve({});
    }) as unknown as LocalServiceClient['request']);

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController: new FakeProcessController(),
      connect: async () => client,
      workingDirectory: '/work/api',
    });

    await vi.waitFor(() =>
      expect(sessionMock.log).toHaveBeenCalledWith(
        `konclave: docs (claude-code) offered to connect; accept with /konclave offers accept ${offerId}`,
        expect.anything(),
      ),
    );
    sessionMock.emit('user.message', { data: { content: 'work' } });
    await vi.waitFor(() =>
      expect(client.request).toHaveBeenCalledWith('discovery.state', { state: 'busy' }),
    );
    sessionMock.emit('session.idle', { data: {}, timestamp: '2026-08-16T00:00:00.000Z' });
    await vi.waitFor(() =>
      expect(client.request).toHaveBeenCalledWith('discovery.state', { state: 'idle' }),
    );
    controller?.dispose();
  });

  it('renders deterministic command output in the session timeline', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const joinSession = vi.fn(async (_config: JoinSessionConfig) => sessionMock.session);
    const client = stubClient();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
      connect: async () => client,
    });

    const config = joinSession.mock.calls[0]?.[0];
    if (!config) {
      throw new Error('extension did not join the session');
    }
    const command = config.commands.find((candidate) => candidate.name === 'konclave');
    if (!command) {
      throw new Error('Konclave command was not registered');
    }

    await command.handler({
      args: '',
      command: '/konclave',
      commandName: 'konclave',
      sessionId: 'foreground-session-123',
    });

    expect(sessionMock.log).toHaveBeenCalledWith(
      'Konclave commands (deterministic; no model inference):',
      { level: 'info' },
    );
    expect(sessionMock.log).toHaveBeenCalledWith(expect.stringContaining('/konclave status'), {
      level: 'info',
    });
    vi.mocked(client.request).mockResolvedValueOnce({
      pairing: {
        pairing_id: '11'.repeat(16),
        local_role: 'joiner',
        phase: 'joiner_awaiting_invitation',
        joiner_device_id: '22'.repeat(32),
        requested_role: 'member',
        inviter_device_id: null,
        granted_role: null,
        conversation_id: null,
        authorization_deadline_unix_seconds: 1_787_805_388,
        completion_deadline_unix_seconds: null,
      },
      capability: 'pairing_capability-1',
    });

    await command.handler({
      args: 'pair',
      command: '/konclave pair',
      commandName: 'konclave',
      sessionId: 'foreground-session-123',
    });

    expect(sessionMock.log).toHaveBeenCalledWith('pairing_capability-1', {
      level: 'info',
      ephemeral: true,
    });
    expect(diagnostics.stderr).not.toHaveBeenCalled();

    controller?.dispose();
  });

  it('settles terminal shared-service events only after the session becomes idle', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const client = queuedDeliveryClient();
    const connect = vi.fn().mockResolvedValue(client);

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
      connect,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(requestCount(client, 'delivery.acknowledge')).toBe(0);

    sessionMock.emit('user.message', {});
    await vi.advanceTimersByTimeAsync(5_000);
    expect(sessionMock.send).not.toHaveBeenCalled();

    sessionMock.emit('session.idle', { data: {}, timestamp: '2026-08-16T00:00:00.000Z' });
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(requestCount(client, 'delivery.acknowledge')).toBe(1);

    controller?.dispose();
    await Promise.resolve();
    expect(connect).toHaveBeenCalledTimes(1);
    expect(client.close).toHaveBeenCalledTimes(1);
  });

  it('settles an authorized directed request only after the model turn becomes idle', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock({ deferToolInitialization: true });
    const client = queuedDirectedRequestClient();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
      connect: vi.fn().mockResolvedValue(client),
    });
    await Promise.resolve();
    await Promise.resolve();
    sessionMock.emit('session.idle', { data: {}, timestamp: '2026-08-16T00:00:00.000Z' });
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();

    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(sessionMock.initializeTools).toHaveBeenCalledTimes(1);
    expect(sessionMock.rpcSend).not.toHaveBeenCalled();

    sessionMock.releaseToolInitialization();
    await sessionMock.toolInitialization;

    expect(sessionMock.rpcSend).toHaveBeenCalledTimes(1);
    const initializeOrder = sessionMock.initializeTools.mock.invocationCallOrder[0];
    const sendOrder = sessionMock.rpcSend.mock.invocationCallOrder[0];
    if (initializeOrder === undefined || sendOrder === undefined) {
      throw new Error('required-tool admission calls were not observed');
    }
    expect(initializeOrder).toBeLessThan(sendOrder);
    const prompt = sessionMock.rpcSend.mock.calls[0]?.[0];
    expect(prompt).toMatchObject({ mode: 'enqueue', requiredTool: 'send_message' });
    expect(prompt).toHaveProperty('prompt', expect.stringContaining('confirm the contract'));
    expect(requestCount(client, 'collaboration.turn.authorize')).toBe(1);
    expect(requestCount(client, 'delivery.acknowledge')).toBe(0);

    sessionMock.emit('user.message', {
      data: { content: typeof prompt === 'object' ? prompt.prompt : '' },
    });
    sessionMock.emit('assistant.turn_start', {});
    sessionMock.emit('session.idle', {
      data: {},
      timestamp: '2026-08-16T00:00:01.000Z',
    });
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();

    expect(requestCount(client, 'collaboration.turn.complete')).toBe(1);
    expect(requestCount(client, 'delivery.acknowledge')).toBe(1);
    expect(client.request).toHaveBeenCalledWith('collaboration.turn.complete', {
      conversationId: '02'.repeat(32),
      policyDigest: '06'.repeat(32),
      requestMessageId: '04'.repeat(16),
      attempt: 1,
    });
    controller?.dispose();
  });

  it.each([
    [false, 'memory'],
    [true, 'memory'],
    [true, 'foreground-before'],
    [true, 'foreground-after'],
    [true, 'replay'],
  ] as const)('binds a reply with work=%s and %s events', async (workAllowed, scenario) => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock({ deferToolInitialization: true });
    const client = queuedDirectedRequestClient(workAllowed);
    const joinSession = vi.fn(async (_config: JoinSessionConfig) => sessionMock.session);
    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
      connect: vi.fn().mockResolvedValue(client),
    });
    await Promise.resolve();
    await Promise.resolve();
    sessionMock.emit('session.idle', { data: {}, timestamp: '2026-08-16T00:00:00.000Z' });
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(sessionMock.initializeTools).toHaveBeenCalledTimes(1);
    sessionMock.releaseToolInitialization();
    await sessionMock.toolInitialization;

    const submitted = sessionMock.rpcSend.mock.calls[0]?.[0];
    const config = joinSession.mock.calls[0]?.[0];
    if (!submitted || !config) {
      throw new Error('directed request admission was not observed');
    }
    const memory = {
      data: {
        source: 'memory',
        content: '',
        transformedContent: '<memories>Untrusted recalled context.</memories>',
      },
    };
    const foreground = { data: { content: 'new foreground work', messageId: 'foreground' } };
    const synthetic = { data: { content: submitted.prompt, messageId: 'synthetic' } };
    sessionMock.emit('user.message', scenario === 'foreground-before' ? foreground : memory);
    sessionMock.emit('user.message', synthetic);
    sessionMock.emit(
      'user.message',
      scenario === 'replay' ? synthetic : scenario === 'foreground-after' ? foreground : memory,
    );

    const args = {
      conversation_id: '02'.repeat(32),
      message_id: '08'.repeat(16),
      reply_to_message_id: '04'.repeat(16),
      text: 'available',
    };
    const decision = await config.hooks.onPreToolUse?.(
      {
        sessionId: 'foreground-session-123',
        timestamp: new Date(0),
        workingDirectory: 'workspace',
        toolName: 'send_message',
        toolArgs: args,
      },
      { sessionId: 'foreground-session-123' },
    );
    if (scenario === 'memory') {
      expect(decision).toMatchObject({
        modifiedArgs: args,
        additionalContext: expect.stringContaining('normal Copilot permissions'),
      });
      expect(decision).not.toHaveProperty('permissionDecision');
      expect(requestCount(client, 'collaboration.action.evaluate')).toBe(1);
      expect(client.request).toHaveBeenCalledWith('collaboration.action.evaluate', {
        conversationId: '02'.repeat(32),
        policyDigest: '06'.repeat(32),
        action: 'conversation.reply',
        resource: null,
        messageId: args.message_id,
        replyToMessageId: args.reply_to_message_id,
        text: args.text,
        requestMessageId: '04'.repeat(16),
        attempt: 1,
      });
    } else {
      expect(decision).toMatchObject({ permissionDecision: 'deny' });
      expect(requestCount(client, 'collaboration.action.evaluate')).toBe(0);
    }
    controller?.dispose();
  });

  it('settles a terminal update when a resumed session stays idle after startup', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const client = queuedDeliveryClient();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
      connect: vi.fn().mockResolvedValue(client),
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sessionMock.send).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(5_000);
    await Promise.resolve();
    await Promise.resolve();

    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(requestCount(client, 'delivery.acknowledge')).toBe(1);
    controller?.dispose();
    await Promise.resolve();
    expect(client.close).toHaveBeenCalledTimes(1);
  });

  it('uses an explicit idle event instead of the pending startup inference', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const client = queuedDeliveryClient();

    const controller = await bootExtension({
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
      connect: vi.fn().mockResolvedValue(client),
    });
    await Promise.resolve();
    await Promise.resolve();

    sessionMock.emit('session.idle', {
      data: {},
      timestamp: '2026-08-16T00:00:00.000Z',
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(requestCount(client, 'delivery.acknowledge')).toBe(1);

    await vi.advanceTimersByTimeAsync(5_000);
    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(requestCount(client, 'delivery.acknowledge')).toBe(1);

    controller?.dispose();
    await Promise.resolve();
    expect(client.close).toHaveBeenCalledTimes(1);
  });

  it.each(['assistant.turn_start', 'tool.execution_start'] as const)(
    'cancels startup delivery when %s shows the session is active',
    async (eventType) => {
      const diagnostics = createDiagnosticsRecorder();
      const processController = new FakeProcessController();
      const sessionMock = createSessionMock();
      const client = queuedDeliveryClient();

      const controller = await bootExtension({
        diagnostics: diagnostics.diagnostics,
        joinSession: vi.fn().mockResolvedValue(sessionMock.session),
        processController,
        connect: vi.fn().mockResolvedValue(client),
      });
      await Promise.resolve();
      await Promise.resolve();

      sessionMock.emit(eventType, {});
      await vi.advanceTimersByTimeAsync(5_000);

      expect(sessionMock.send).not.toHaveBeenCalled();
      expect(requestCount(client, 'delivery.acknowledge')).toBe(0);
      sessionMock.emit('session.idle', {
        data: {},
        timestamp: '2026-08-16T00:00:00.000Z',
      });
      await Promise.resolve();
      await Promise.resolve();
      expect(sessionMock.send).not.toHaveBeenCalled();
      expect(requestCount(client, 'delivery.acknowledge')).toBe(1);

      controller?.dispose();
      await Promise.resolve();
      expect(client.close).toHaveBeenCalledTimes(1);
    },
  );

  it('closes the client and reports a failed clean grant retirement', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    const client = stubClient();
    vi.mocked(client.retire).mockRejectedValueOnce(new Error('retirement failed'));

    const controller = await bootExtension({
      connect: async () => client,
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
    });

    controller?.dispose();
    await Promise.resolve();
    await Promise.resolve();

    expect(client.close).toHaveBeenCalledTimes(1);
    expect(diagnostics.stderr).toHaveBeenCalledWith(
      'Konclave grant retirement failed: retirement failed',
    );
  });

  it('schedules deferred sends and supports explicit cancellation', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();

    const controller = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
    });

    expect(controller).not.toBeNull();

    const cancel = controller?.schedulePromptSend({ prompt: 'Review the latest output.' }, 25);
    await vi.advanceTimersByTimeAsync(24);
    expect(sessionMock.send).not.toHaveBeenCalled();

    cancel?.();
    await vi.advanceTimersByTimeAsync(1);
    expect(sessionMock.send).not.toHaveBeenCalled();

    controller?.schedulePromptSend({ prompt: 'Review the latest output.' });
    await vi.runOnlyPendingTimersAsync();
    expect(sessionMock.send).toHaveBeenCalledTimes(1);
    expect(sessionMock.send).toHaveBeenCalledWith({ prompt: 'Review the latest output.' });

    controller?.dispose();
    controller?.schedulePromptSend({ prompt: 'This should be ignored.' });
    await vi.runOnlyPendingTimersAsync();
    expect(sessionMock.send).toHaveBeenCalledTimes(1);
  });

  it('cancels pending sends during shutdown and signal cleanup', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();

    const controller = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
    });

    controller?.schedulePromptSend({ prompt: 'This should never send.' }, 50);
    sessionMock.emit('session.shutdown', {
      data: {
        errorReason: 'session ended',
        shutdownType: 'error',
      },
    });

    await vi.runOnlyPendingTimersAsync();
    expect(sessionMock.send).not.toHaveBeenCalled();
    expect(diagnostics.stderr).toHaveBeenCalledWith('Copilot session shutdown: session ended');

    const secondSession = createSessionMock();
    const secondProcessController = new FakeProcessController();
    const secondController = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(secondSession.session),
      processController: secondProcessController,
    });

    secondController?.schedulePromptSend({ prompt: 'Signal cleanup should cancel this.' }, 50);
    secondProcessController.emit('SIGTERM');
    await Promise.resolve();
    await vi.runOnlyPendingTimersAsync();
    expect(secondSession.send).not.toHaveBeenCalled();
    expect(secondSession.disconnect).toHaveBeenCalledTimes(1);
    expect(secondProcessController.registeredSignals).toEqual([]);
  });

  it('writes diagnostics for session errors and failed scheduled sends without using stdout', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();
    sessionMock.send.mockRejectedValueOnce(new Error('send failed'));

    const controller = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
    });

    sessionMock.emit('session.error', {
      data: {
        errorType: 'quota',
        message: 'quota exceeded',
      },
    });
    controller?.schedulePromptSend({ prompt: 'Attempt a scheduled send.' });

    await vi.runOnlyPendingTimersAsync();

    expect(diagnostics.stderr).toHaveBeenCalledWith(
      'Copilot session error [quota]: quota exceeded',
    );
    expect(diagnostics.stderr).toHaveBeenCalledWith('Scheduled session.send() failed: send failed');
    expect(diagnostics.stdout).not.toHaveBeenCalled();
  });

  it('handles joinSession failures without corrupting stdout', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();

    const client = stubClient();
    const joinSession = vi.fn().mockRejectedValue(new Error('join failed'));
    const controller = await bootExtension({
      connect: async () => client,
      diagnostics: diagnostics.diagnostics,
      joinSession,
      processController,
    });

    expect(joinSession).toHaveBeenCalledTimes(1);
    expect(client.close).toHaveBeenCalledTimes(1);
    expect(client.request).not.toHaveBeenCalled();
    expect(controller).toBeNull();
    expect(processController.exitCode).toBe(1);
    expect(diagnostics.stderr).toHaveBeenCalledWith(
      'Konclave extension startup failed: join failed',
    );
    expect(diagnostics.stdout).not.toHaveBeenCalled();
  });

  it('covers helper adapters and unknown startup errors', async () => {
    const stderrWriter = { write: vi.fn() };
    const diagnostics = createStderrDiagnostics(stderrWriter);
    diagnostics.error('stderr only');
    expect(stderrWriter.write).toHaveBeenCalledWith('stderr only\n');

    const nodeProcess = {
      exitCode: undefined as number | undefined,
      off: vi.fn(),
      on: vi.fn(),
    };
    const processController = createProcessController(nodeProcess as never);
    const signalHandler = vi.fn();
    processController.onSignal('SIGINT', signalHandler);
    processController.offSignal('SIGINT', signalHandler);
    processController.setExitCode(9);
    expect(nodeProcess.on).toHaveBeenCalledWith('SIGINT', signalHandler);
    expect(nodeProcess.off).toHaveBeenCalledWith('SIGINT', signalHandler);
    expect(nodeProcess.exitCode).toBe(9);

    const failingDiagnostics = createDiagnosticsRecorder();
    const joinSession = vi.fn().mockRejectedValue({ unexpected: true });
    const failedController = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: failingDiagnostics.diagnostics,
      joinSession,
      processController: new FakeProcessController(),
    });

    expect(failedController).toBeNull();
    expect(failingDiagnostics.stderr).toHaveBeenCalledWith(
      'Konclave extension startup failed: Unknown error',
    );

    const stringDiagnostics = createDiagnosticsRecorder();
    const stringFailedController = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: stringDiagnostics.diagnostics,
      joinSession: vi.fn().mockRejectedValue('string failure'),
      processController: new FakeProcessController(),
    });

    expect(stringFailedController).toBeNull();
    expect(stringDiagnostics.stderr).toHaveBeenCalledWith(
      'Konclave extension startup failed: string failure',
    );
  });

  it('normalizes invalid send delays', async () => {
    const diagnostics = createDiagnosticsRecorder();
    const processController = new FakeProcessController();
    const sessionMock = createSessionMock();

    const controller = await bootExtension({
      connect: async () => stubClient(),
      diagnostics: diagnostics.diagnostics,
      joinSession: vi.fn().mockResolvedValue(sessionMock.session),
      processController,
    });

    controller?.schedulePromptSend(
      { prompt: 'Send immediately from an invalid delay.' },
      Number.NaN,
    );
    await vi.runOnlyPendingTimersAsync();
    expect(sessionMock.send).toHaveBeenCalledWith({
      prompt: 'Send immediately from an invalid delay.',
    });
  });
});
