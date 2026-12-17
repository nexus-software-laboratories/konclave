import { describe, expect, it, vi } from 'vitest';

import { LocalServiceError, type LocalServiceClient } from '../src/service/client.js';
import { createKonclaveCommands, type CommandDependencies } from '../src/service/commands.js';
import {
  connectByLabel,
  defaultSessionLabel,
  deriveSessionAlias,
  listSessions,
  normalizeSessionLabel,
  pendingOffers,
  registerSession,
  sessionDiscoveryIdentity,
  type DiscoveryIdentity,
} from '../src/service/discovery.js';
import { allOperations, discoveryOperations } from '../src/service/operations.js';
import { konclaveTools } from '../src/service/tools.js';

const pairingId = '11'.repeat(16);
const conversationId = '22'.repeat(32);
const localDeviceId = '33'.repeat(32);
const peerDeviceId = '44'.repeat(32);
const offerId = '55'.repeat(16);
const docs = { handle: '66'.repeat(16), harness: 'claude-code', label: 'docs', state: 'idle' };
const api = { handle: '77'.repeat(16), harness: 'copilot', label: 'api', state: 'busy' };

type Handler = (payload: Record<string, unknown>) => unknown;

function fakeClient(handlers: Record<string, Handler>) {
  const request = vi.fn(async (operation: string, payload: unknown = {}) => {
    const handler = handlers[operation];
    if (!handler) {
      throw new Error(`unexpected operation: ${operation}`);
    }
    return handler(payload as Record<string, unknown>);
  });
  const client: LocalServiceClient = {
    profile: 'session-0123456789abcdef01234567',
    request: request as unknown as LocalServiceClient['request'],
    retire: vi.fn().mockResolvedValue(undefined),
    close: vi.fn(),
    connected: true,
  };
  return { client, request };
}

function pairing(overrides: Record<string, unknown> = {}) {
  return {
    pairing_id: pairingId,
    local_role: 'joiner',
    phase: 'joiner_awaiting_invitation',
    joiner_device_id: localDeviceId,
    requested_role: 'member',
    inviter_device_id: null,
    granted_role: null,
    conversation_id: null,
    authorization_deadline_unix_seconds: 4_000_000_000,
    completion_deadline_unix_seconds: null,
    ...overrides,
  };
}

const accountTrusted = () => ({
  profile: 'session-test',
  deviceId: localDeviceId,
  relayConfigured: true,
  watchedConversations: 0,
  pendingEvents: 0,
  claimedEvents: 0,
  deliveryDegraded: false,
  authorizationPolicy: 'AccountTrusted',
  authorizationProvider: 'AccountTrusted',
  authorizationEvidence: ['account_trusted'],
  authorizationGeneration: 1,
  authorizationPolicyVersion: 1,
  grantExpiresAtUnixMilliseconds: Date.now() + 60_000,
  grantCapabilities: 15,
  activeGrants: 1,
  activeGrantsForIssuer: 1,
  activeGrantsForProfile: 1,
  grantLimit: 256,
  grantLimitPerIssuer: 128,
  grantLimitPerProfile: 32,
});

function baseHandlers(devices: unknown[] = []): Record<string, Handler> {
  return {
    [discoveryOperations.register]: () => ({ handle: '88'.repeat(16) }),
    [discoveryOperations.unregister]: () => ({}),
    'service.status': accountTrusted,
    set_active_conversation: (payload) => ({ active_conversation_id: payload.conversation_id }),
    list_trusted_devices: () => ({ devices }),
    set_trusted_device_alias: (payload) => ({
      alias: payload.alias,
      device_id: payload.device_id,
      decision: 'inserted',
    }),
  };
}

function run(
  handlers: Record<string, Handler>,
  discovery?: DiscoveryIdentity,
  extra: Partial<CommandDependencies> = {},
) {
  const { client, request } = fakeClient(handlers);
  const lines: string[] = [];
  const dependencies: CommandDependencies = {
    client,
    output: { write: (line) => void lines.push(line) },
    sleep: async () => {},
    ...(discovery === undefined ? {} : { discovery }),
    ...extra,
  };
  const [command] = createKonclaveCommands(dependencies);
  const invoke = async (args: string) =>
    command?.handler({
      args,
      command: `/konclave ${args}`,
      commandName: 'konclave',
      sessionId: 'test-session',
    });
  /** Runs a command and returns the failure line it wrote. */
  const failure = async (args: string): Promise<string> => {
    const before = lines.length;
    await invoke(args);
    const written = lines.slice(before).join('\n');
    expect(written).toMatch(/^konclave: /mu);
    return written;
  };
  return { invoke, failure, lines, request };
}

describe('session labels and aliases', () => {
  it('normalizes labels the way the service does', () => {
    expect(normalizeSessionLabel('  api \t server  ')).toBe('api server');
    expect(normalizeSessionLabel('a\u0007b')).toBe('ab');
    expect(normalizeSessionLabel(' \n ')).toBeNull();
    expect([...(normalizeSessionLabel('é'.repeat(80)) ?? '')]).toHaveLength(64);
    expect(defaultSessionLabel('/work/api-server')).toBe('api-server');
    expect(defaultSessionLabel(undefined)).toBeNull();
    expect(sessionDiscoveryIdentity('/work/web')).toMatchObject({ label: 'web' });
  });

  it('derives aliases from labels as the ADR specifies', () => {
    expect(deriveSessionAlias('API Server!!')).toBe('api-server');
    expect(deriveSessionAlias('--Docs__v2--')).toBe('docs-v2');
    expect(deriveSessionAlias('日本')).toBeNull();
    const long = deriveSessionAlias(`${'a'.repeat(31)} b`);
    expect(long).toBe('a'.repeat(31));
    expect(deriveSessionAlias('x'.repeat(40))).toHaveLength(32);
  });
});

describe('discovery operations', () => {
  it('stays off the agent tool surface', () => {
    for (const operation of Object.values(discoveryOperations)) {
      expect(allOperations).toContain(operation);
      expect(konclaveTools.map((tool) => tool.name)).not.toContain(operation);
    }
  });

  it('registers, opts out, and treats a refusal as discovery being unavailable', async () => {
    const { client, request } = fakeClient(baseHandlers());
    await expect(registerSession(client, { label: 'api', workspace: '/w' })).resolves.toBe(
      'registered',
    );
    expect(request).toHaveBeenLastCalledWith('discovery.register', {
      label: 'api',
      workspace: '/w',
    });
    await expect(registerSession(client, { label: null })).resolves.toBe('opted_out');
    expect(request).toHaveBeenLastCalledWith('discovery.unregister', {});

    const refused = fakeClient({
      [discoveryOperations.register]: () => {
        throw new LocalServiceError('discovery.register', 'not_authorized');
      },
    });
    await expect(registerSession(refused.client, { label: 'api' })).resolves.toBe('unavailable');
    const failing = fakeClient({
      [discoveryOperations.register]: () => {
        throw new LocalServiceError('discovery.register', 'internal');
      },
    });
    await expect(registerSession(failing.client, { label: 'api' })).rejects.toThrow('internal');
  });

  it('rejects malformed roster, connect, and offer responses', async () => {
    const malformed = [
      { sessions: [{ ...docs, harness: 'generic' }] },
      { sessions: [{ ...docs, state: 'away' }] },
      { sessions: [{ ...docs, label: 'do\u0007cs' }] },
      { sessions: [{ ...docs, label: '' }] },
      { sessions: [{ ...docs, handle: 'zz' }] },
      { sessions: 'docs' },
    ];
    for (const result of malformed) {
      const { client } = fakeClient({ [discoveryOperations.list]: () => result });
      await expect(listSessions(client)).rejects.toThrow();
    }
    for (const result of [
      null,
      { status: 'unresolved', reason: 'maybe', sessions: [] },
      { status: 'existing', conversationId: 'zz', to: docs },
      { status: 'offered', offerId, expiresInMilliseconds: -1, to: docs },
      { status: 'joined' },
    ]) {
      const { client } = fakeClient({ [discoveryOperations.connect]: () => result });
      await expect(connectByLabel(client, 'docs')).rejects.toThrow();
    }
    for (const result of [
      { offers: [{ offerId, from: docs, expiresInMilliseconds: 1, decision: 'work' }] },
      { offers: null },
    ]) {
      const { client } = fakeClient({ [discoveryOperations.offers]: () => result });
      await expect(pendingOffers(client)).rejects.toThrow();
    }
  });
});

describe('discovery commands', () => {
  it('lists sessions after registering again', async () => {
    const { invoke, lines, request } = run(
      { ...baseHandlers(), [discoveryOperations.list]: () => ({ sessions: [docs, api] }) },
      { label: 'web' },
    );
    await invoke('sessions');
    expect(request.mock.calls.map(([operation]) => operation)).toEqual([
      'discovery.register',
      'discovery.list',
    ]);
    expect(lines).toEqual(['docs (claude-code, idle)', 'api (copilot, busy)']);
  });

  it('refuses discovery commands without an identity or with discovery off', async () => {
    expect(await run(baseHandlers()).failure('sessions')).toContain('unavailable');
    expect(await run(baseHandlers(), { label: null }).failure('sessions')).toContain('discover as');
    const off = run(
      {
        ...baseHandlers(),
        [discoveryOperations.register]: () => {
          throw new LocalServiceError('discovery.register', 'not_authorized');
        },
      },
      { label: 'web' },
    );
    expect(await off.failure('sessions')).toContain('local discovery is off');
  });

  it('renames and opts out through discover', async () => {
    const identity: DiscoveryIdentity = { label: 'web' };
    const { invoke, failure, lines, request } = run(baseHandlers(), identity);
    await invoke('discover');
    await invoke('discover as  Front   End ');
    expect(identity.label).toBe('Front End');
    expect(request).toHaveBeenLastCalledWith('discovery.register', { label: 'Front End' });
    await invoke('discover off');
    expect(identity.label).toBeNull();
    expect(request).toHaveBeenLastCalledWith('discovery.unregister', {});
    expect(lines).toEqual([
      'discovery: discoverable as web',
      'discovery: discoverable as Front End',
      'discovery: this session is not discoverable',
    ]);
    expect(await failure('discover loudly')).toContain('usage');
    expect(await failure('discover as ')).toContain('usage');
  });

  it('shows the roster when a label does not resolve', async () => {
    const { invoke, lines } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.connect]: () => ({
          status: 'unresolved',
          reason: 'ambiguous',
          sessions: [docs],
        }),
      },
      { label: 'web' },
    );
    await invoke('connect docs');
    expect(lines[0]).toContain('matches more than one session');
    expect(lines[1]).toBe('docs (claude-code, idle)');
  });

  it('reuses an existing shared conversation', async () => {
    const { invoke, lines, request } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.connect]: () => ({ status: 'existing', conversationId, to: docs }),
      },
      { label: 'web' },
    );
    await invoke('connect docs');
    expect(request).toHaveBeenCalledWith('set_active_conversation', {
      conversation_id: conversationId,
    });
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain('sync_pairing');
    expect(lines.at(-1)).toContain('(existing conversation)');
  });

  it('connects by label, completes the joiner pairing, and records the alias', async () => {
    const { invoke, lines, request } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.connect]: () => ({
          status: 'offered',
          offerId,
          expiresInMilliseconds: 120_000,
          to: { ...docs, label: 'Docs Writer' },
          pairing: pairing(),
        }),
        sync_pairing: () => ({
          processed_records: 1,
          pairing: pairing({
            phase: 'completed',
            inviter_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
        }),
      },
      { label: 'web' },
    );
    await invoke('connect Docs Writer');
    expect(request).toHaveBeenCalledWith('discovery.connect', { label: 'Docs Writer' });
    expect(request).toHaveBeenCalledWith('set_trusted_device_alias', {
      device_id: peerDeviceId,
      alias: 'docs-writer',
    });
    const output = lines.join('\n');
    expect(output).toContain('no independent identity verification');
    expect(output).toContain(`connected to Docs Writer: ${conversationId}`);
  });

  it('explains a refused connect', async () => {
    const { failure } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.connect]: () => {
          throw new LocalServiceError('discovery.connect', 'conflict');
        },
      },
      { label: 'web' },
    );
    expect(await failure('connect docs')).toContain("shares this session's profile");
  });

  it('accepts labels the service listed even when they hold unusual spacing', async () => {
    const { client } = fakeClient({
      [discoveryOperations.list]: () => ({ sessions: [{ ...docs, label: 'a\uFEFFb' }] }),
    });
    await expect(listSessions(client)).resolves.toMatchObject([{ label: 'a\uFEFFb' }]);
  });

  it('keeps mistyped tokens and URIs on the token path', async () => {
    const { failure, request } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.register]: () => {
          throw new LocalServiceError('discovery.register', 'not_authorized');
        },
      },
      { label: 'web' },
    );
    expect(await failure('connect 000G40R40M30E209185GR38E1')).toContain(
      '26-character pairing token',
    );
    expect(await failure('connect konclave://pair/nope')).toContain('26-character pairing token');
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain('discovery.connect');
  });

  it('reports an alias failure without failing a completed connection', async () => {
    const { invoke, lines } = run(
      {
        ...baseHandlers([{ alias: 'stale', device_id: '99'.repeat(32), status: 'unsupported' }]),
        [discoveryOperations.connect]: () => ({
          status: 'offered',
          offerId,
          expiresInMilliseconds: 1_000,
          to: docs,
          pairing: pairing({
            phase: 'completed',
            inviter_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
        }),
        set_trusted_device_alias: () => {
          throw new Error('alias write raced');
        },
      },
      { label: 'web' },
    );
    await invoke('connect docs');
    const output = lines.join('\n');
    expect(output).toContain('no alias recorded: alias write raced');
    expect(output).toContain(`connected to docs: ${conversationId}`);
  });

  it('treats an unsupported binding as taking its alias', async () => {
    const { invoke, lines, request } = run(
      {
        ...baseHandlers([{ alias: 'docs', device_id: '99'.repeat(32), status: 'unsupported' }]),
        [discoveryOperations.connect]: () => ({
          status: 'offered',
          offerId,
          expiresInMilliseconds: 1_000,
          to: docs,
          pairing: pairing({
            phase: 'completed',
            inviter_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
        }),
      },
      { label: 'web' },
    );
    await invoke('connect docs');
    expect(lines.join('\n')).toContain('no alias recorded: docs already names another device');
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain(
      'set_trusted_device_alias',
    );
  });

  it('keeps pairing tokens on the token path', async () => {
    const { failure, request } = run(
      {
        ...baseHandlers(),
        redeem_pairing_rendezvous: () => {
          throw new Error('token path');
        },
      },
      { label: 'web' },
    );
    expect(await failure('connect 000G40R40M30E209185GR38E1W')).toContain('token path');
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain('discovery.connect');
  });

  it('lists, declines, and accepts offers as the inviter', async () => {
    const offer = { offerId, from: api, expiresInMilliseconds: 61_000, decision: 'accept' };
    const { invoke, failure, lines, request } = run(
      {
        ...baseHandlers([{ alias: 'api', device_id: '99'.repeat(32), status: 'active' }]),
        [discoveryOperations.offers]: () => ({ offers: [offer] }),
        [discoveryOperations.decline]: () => ({}),
        [discoveryOperations.accept]: () =>
          pairing({
            local_role: 'inviter',
            phase: 'completed',
            joiner_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
            inviter_device_id: localDeviceId,
          }),
      },
      { label: 'web' },
    );
    await invoke('offers');
    expect(lines[0]).toBe(
      `offer ${offerId} from api (copilot, busy); expires in 61s; local-auto-accept applies`,
    );
    await invoke(`offers decline ${offerId}`);
    expect(request).toHaveBeenCalledWith('discovery.decline', { offerId });
    await invoke(`offers accept ${offerId}`);
    expect(request).toHaveBeenCalledWith('discovery.accept', { offerId });
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain(
      'set_trusted_device_alias',
    );
    const output = lines.join('\n');
    expect(output).toContain('no alias recorded: api already names another device');
    expect(output).toContain(`connected to api: ${conversationId}`);
    expect(await failure(`offers keep ${offerId}`)).toContain('usage');
    expect(await failure(`offers accept ${'ab'.repeat(16)}`)).toContain('not pending');
  });

  it('leaves another active conversation selected for an accept the operator did not type', async () => {
    const otherConversation = '99'.repeat(32);
    const handlers = (active: string | null) => ({
      ...baseHandlers(),
      list_conversations: () => ({
        conversation_ids: [otherConversation, conversationId],
        active_conversation_id: active,
      }),
      [discoveryOperations.offers]: () => ({
        offers: [{ offerId, from: api, expiresInMilliseconds: 1_000, decision: 'accept' }],
      }),
      [discoveryOperations.accept]: () =>
        pairing({
          local_role: 'inviter',
          phase: 'completed',
          joiner_device_id: peerDeviceId,
          conversation_id: conversationId,
          granted_role: 'member',
        }),
    });
    const kept = run(
      handlers(otherConversation),
      { label: 'web' },
      { keepActiveConversation: true },
    );
    await kept.invoke(`offers accept ${offerId}`);
    expect(kept.request.mock.calls.map(([operation]) => operation)).not.toContain(
      'set_active_conversation',
    );
    expect(kept.lines.join('\n')).toContain(
      `active conversation unchanged; select it with /konclave use ${conversationId}`,
    );

    const first = run(handlers(null), { label: 'web' }, { keepActiveConversation: true });
    await first.invoke(`offers accept ${offerId}`);
    expect(first.request).toHaveBeenCalledWith('set_active_conversation', {
      conversation_id: conversationId,
    });
  });

  it('keeps an existing alias for the peer device', async () => {
    const { invoke, lines, request } = run(
      {
        ...baseHandlers([{ alias: 'old-name', device_id: peerDeviceId, status: 'active' }]),
        [discoveryOperations.offers]: () => ({
          offers: [{ offerId, from: api, expiresInMilliseconds: 1_000, decision: 'prompt' }],
        }),
        [discoveryOperations.accept]: () =>
          pairing({
            local_role: 'inviter',
            phase: 'completed',
            joiner_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
      },
      { label: 'web' },
    );
    await invoke(`offers accept ${offerId}`);
    expect(lines.join('\n')).toContain('alias: old-name (kept)');
    expect(request.mock.calls.map(([operation]) => operation)).not.toContain(
      'set_trusted_device_alias',
    );
  });

  it('reports no offers and labels without letters', async () => {
    const { invoke, lines } = run(
      {
        ...baseHandlers(),
        [discoveryOperations.offers]: () => ({ offers: [] }),
        [discoveryOperations.connect]: () => ({
          status: 'offered',
          offerId,
          expiresInMilliseconds: 1_000,
          to: { ...docs, label: '日本' },
          pairing: pairing({
            phase: 'completed',
            inviter_device_id: peerDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
        }),
      },
      { label: 'web' },
    );
    await invoke('offers');
    await invoke('connect 日本');
    expect(lines[0]).toBe('connection offers: none');
    expect(lines.join('\n')).toContain('no alias recorded: the session label has no letters');
  });
});
