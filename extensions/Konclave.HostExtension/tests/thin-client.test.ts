import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { EventEmitter } from 'node:events';
import { encodeFrame, FrameError, FrameReader, decodeFrameLength } from '../src/service/framing.js';
import {
  privateKeyFromSeed,
  privateKeyFromSeedAndZeroize,
  publicKeyFromRaw,
  rawPublicKey,
  signMessage,
  verifyMessage,
} from '../src/service/keys.js';
import {
  assertCanonicalProfile,
  clientSigningMessage,
  encodeIssuerTranscript,
  serviceSigningMessage,
} from '../src/service/transcript.js';
import { createKonclaveTools, konclaveTools } from '../src/service/tools.js';
import {
  createKonclaveCommands as createCommands,
  parseCommandArguments,
  type CommandDependencies,
  type CommandOutputOptions,
} from '../src/service/commands.js';
import {
  toolOperations,
  isKnownOperation,
  type ServiceStatusResult,
} from '../src/service/operations.js';
import {
  createLocalServiceDeliveryChannel,
  readConversationWake,
} from '../src/service/delivery.js';
import { createExtensionJoinConfig, deriveProfileId } from '../src/runtime.js';
import { LocalServiceError, type LocalServiceClient } from '../src/service/client.js';
import { attachLocalFailure } from '../src/service/failure-diagnostics.js';

function createKonclaveCommands(dependencies: CommandDependencies) {
  return createCommands({ ...dependencies, outputMode: 'verbose' });
}

function stubClient(request = vi.fn().mockResolvedValue({})): LocalServiceClient {
  return {
    profile: 'session-0123456789abcdef01234567',
    request: request as unknown as LocalServiceClient['request'],
    retire: vi.fn().mockResolvedValue(undefined),
    close: vi.fn(),
    connected: true,
  };
}

function serviceStatus(overrides: Partial<ServiceStatusResult> = {}): ServiceStatusResult {
  return {
    profile: 'session-test',
    deviceId: 'aa'.repeat(32),
    relayConfigured: true,
    watchedConversations: 2,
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
    activeGrants: 3,
    activeGrantsForIssuer: 3,
    activeGrantsForProfile: 1,
    grantLimit: 256,
    grantLimitPerIssuer: 128,
    grantLimitPerProfile: 32,
    ...overrides,
  };
}

const pairingId = '11'.repeat(16);
const pairingToken = '000G40R40M30E209185GR38E1W';
const conversationId = '22'.repeat(32);
const joinerDeviceId = '33'.repeat(32);
const inviterDeviceId = '44'.repeat(32);
const shortCodeAttemptId = '55'.repeat(16);
const shortCodeSas = '123456';
const repeatPairingOperationId = '66'.repeat(16);
const selectedConversationCases = [
  ['send -- hello', 'send_message', { text: 'hello' }],
  ['request -- hello', 'send_directed_request', { text: 'hello' }],
  [
    `request --to ${inviterDeviceId} -- hello`,
    'send_directed_request',
    { target_device_id: inviterDeviceId, text: 'hello' },
  ],
  [
    `request ${'77'.repeat(16)} --to ${inviterDeviceId} -- retry`,
    'send_directed_request',
    { target_device_id: inviterDeviceId, message_id: '77'.repeat(16), text: 'retry' },
  ],
  [
    `request --to ${inviterDeviceId} ${'77'.repeat(16)} -- hello --to literal`,
    'send_directed_request',
    {
      target_device_id: inviterDeviceId,
      message_id: '77'.repeat(16),
      text: 'hello --to literal',
    },
  ],
  [
    `request ${'77'.repeat(16)} -- retry`,
    'send_directed_request',
    { message_id: '77'.repeat(16), text: 'retry' },
  ],
  [
    `reply ${'66'.repeat(16)} ${'77'.repeat(16)} -- reply`,
    'send_message',
    { reply_to_message_id: '66'.repeat(16), message_id: '77'.repeat(16), text: 'reply' },
  ],
  ['messages', 'read_messages', { after_cursor: 0, order: 'desc', limit: 10 }],
  ['messages 7', 'read_messages', { after_cursor: 7, order: 'desc', limit: 10 }],
  ['mute', 'set_auto_delivery', { enabled: false }],
  ['unmute', 'set_auto_delivery', { enabled: true }],
  [`diagnose ${'77'.repeat(16)}`, 'get_message_delivery_status', { message_id: '77'.repeat(16) }],
] as const;

const implicitConversationCases = [
  ...selectedConversationCases,
  [
    `approve ${pairingId}`,
    'authorize_pairing_joiner',
    { pairing_id: pairingId, granted_role: 'member' },
  ],
  [
    `approve ${pairingId} administrator`,
    'authorize_pairing_joiner',
    { pairing_id: pairingId, granted_role: 'administrator' },
  ],
  ['policy status', 'get_collaboration_policy_status', {}],
] as const;

function conversationSelectionClient(pairingOverrides: Record<string, unknown> = {}) {
  let activeConversationId = conversationId;
  const request = vi.fn(async (operation: string, payload: unknown): Promise<unknown> => {
    if (operation === 'list_conversations') {
      return {
        conversation_ids: [conversationId, '99'.repeat(32)],
        active_conversation_id: activeConversationId,
      };
    }
    if (operation === 'get_pairing_status') {
      return pairingStatus({
        local_role: 'inviter',
        phase: 'inviter_awaiting_authorization',
        requested_role: 'administrator',
        ...pairingOverrides,
      });
    }
    if (typeof payload !== 'object' || payload === null || !('conversation_id' in payload)) {
      throw new Error('missing conversation selection');
    }
    if (operation === 'set_active_conversation') {
      if (typeof payload.conversation_id !== 'string') {
        throw new Error('invalid conversation selection');
      }
      activeConversationId = payload.conversation_id;
      return { active_conversation_id: activeConversationId };
    }
    switch (operation) {
      case 'authorize_pairing_joiner':
        if (!('granted_role' in payload)) {
          throw new Error('missing granted role');
        }
        return pairingStatus({
          local_role: 'inviter',
          phase: 'inviter_awaiting_join_proof',
          conversation_id: payload.conversation_id,
          granted_role: payload.granted_role,
          inviter_device_id: inviterDeviceId,
        });
      case 'send_message':
      case 'send_directed_request':
        if (!('message_id' in payload)) {
          throw new Error('missing message identity');
        }
        return {
          conversation_id: payload.conversation_id,
          message_id: payload.message_id,
          sender_counter: 1,
          cursor: 9,
        };
      case 'sync_messages':
      case 'read_messages':
        return { messages: [], has_more: false };
      case 'set_auto_delivery':
        return {};
      case 'get_message_delivery_status':
        return {
          message_status: 'not_observed',
          auto_delivery_enabled: true,
          profile_delivery_degraded: false,
          remote_outcome: 'unknown',
        };
      case 'get_collaboration_policy_status':
        return { conversation_id: payload.conversation_id, active_policy: null };
      default:
        throw new Error(`unexpected operation: ${operation}`);
    }
  });
  return { client: stubClient(request), request };
}

function historyMessage(cursor: number, timestamp = Date.UTC(2026, 9, 1)) {
  return {
    message_id: cursor.toString(16).padStart(32, '0'),
    sender_device_id: inviterDeviceId,
    cursor,
    sent_at_unix_milliseconds: timestamp,
    direction: 'inbound',
    content_type: 'text',
    text: `history-${cursor}`,
    duplicate: false,
  };
}

function historyCommandFixture(
  getPage: () => unknown,
  outputMode: 'normal' | 'verbose' = 'verbose',
) {
  const { client, request } = conversationSelectionClient();
  const implementation = request.getMockImplementation();
  if (!implementation) {
    throw new Error('selection client implementation is missing');
  }
  request.mockImplementation(async (operation, payload) =>
    operation === 'read_messages' ? getPage() : implementation(operation, payload),
  );
  const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
  const command = createCommands({
    client,
    outputMode,
    output: {
      write: (line, options) => {
        entries.push({ line, options });
      },
    },
  })[0];
  if (!command) {
    throw new Error('history command is missing');
  }
  return { command, request, entries };
}

function pairingStatus(overrides: Record<string, unknown> = {}) {
  return {
    pairing_id: pairingId,
    local_role: 'joiner',
    phase: 'joiner_awaiting_invitation',
    joiner_device_id: joinerDeviceId,
    requested_role: 'member',
    inviter_device_id: null,
    granted_role: null,
    conversation_id: null,
    authorization_deadline_unix_seconds: 1_787_805_388,
    completion_deadline_unix_seconds: null,
    ...overrides,
  };
}

function shortCodeStatus(overrides: Record<string, unknown> = {}) {
  return {
    attempt_id: shortCodeAttemptId,
    local_role: 'creator',
    phase: 'creator_awaiting_claim',
    local_device_id: joinerDeviceId,
    peer_device_id: null,
    sas: null,
    deadline_unix_seconds: 1_787_805_388,
    local_confirmed: false,
    peer_confirmed: false,
    pairing_id: null,
    ...overrides,
  };
}

function repeatPairingStatus(overrides: Record<string, unknown> = {}) {
  return {
    operation_id: repeatPairingOperationId,
    role: 'initiator',
    phase: 'initiator_awaiting_response',
    peer_device_id: joinerDeviceId,
    conversation_id: conversationId,
    pairing_id: null,
    deadline_unix_seconds: 2_000_000_000,
    ...overrides,
  };
}

function commandContext(args: string) {
  return {
    args,
    command: `/konclave ${args}`.trim(),
    commandName: 'konclave',
    sessionId: 'test-session',
  };
}

describe('shared local service transcript', () => {
  const fixture = JSON.parse(
    readFileSync(
      join(
        process.cwd(),
        '..',
        '..',
        'fixtures',
        'local-service',
        'v2',
        'authorization-transcript.json',
      ),
      'utf8',
    ),
  ) as Record<string, string | number>;
  const issuerKey = privateKeyFromSeed(
    Buffer.from(Array.from({ length: 32 }, (_, index) => index)),
  );
  const serviceKey = privateKeyFromSeed(
    Buffer.from(Array.from({ length: 32 }, (_, index) => index + 32)),
  );
  const parts = {
    issuerKeyId: Buffer.alloc(16, 1),
    issuerKeyVersion: 3,
    issuerPublicKey: rawPublicKey(issuerKey),
    clientInstance: Buffer.alloc(16, 2),
    harness: 'copilot' as const,
    clientChallenge: Buffer.alloc(32, 3),
    serviceChallenge: Buffer.alloc(32, 4),
    serviceKey: rawPublicKey(serviceKey),
  };

  it('reproduces deterministic protocol-v2 issuer transcript bytes', () => {
    const transcript = encodeIssuerTranscript(parts);
    const again = encodeIssuerTranscript({ ...parts });

    expect(transcript).toEqual(again);
    expect(transcript.readUInt16BE(0)).toBe(2);
    expect(transcript.readUInt8(2)).toBe(1);
    expect(clientSigningMessage(transcript).subarray(32)).toEqual(transcript);
    expect(serviceSigningMessage(transcript).subarray(32)).toEqual(transcript);
  });

  it('verifies both role-separated protocol-v2 signatures', () => {
    const transcript = encodeIssuerTranscript(parts);
    const clientSignature = signMessage(issuerKey, clientSigningMessage(transcript));
    const serviceSignature = signMessage(serviceKey, serviceSigningMessage(transcript));

    expect(
      verifyMessage(
        publicKeyFromRaw(parts.issuerPublicKey),
        clientSigningMessage(transcript),
        clientSignature,
      ),
    ).toBe(true);
    expect(
      verifyMessage(
        publicKeyFromRaw(parts.serviceKey),
        serviceSigningMessage(transcript),
        serviceSignature,
      ),
    ).toBe(true);
  });

  it('matches the shared protocol-v2 issuer vector', () => {
    const hex = (name: string): Buffer => Buffer.from(String(fixture[name]), 'hex');
    const transcript = encodeIssuerTranscript({
      issuerKeyId: hex('issuerKeyId'),
      issuerKeyVersion: Number(fixture.issuerKeyVersion),
      issuerPublicKey: hex('issuerPublicKey'),
      clientInstance: hex('issuerClientInstance'),
      harness: 'copilot',
      clientChallenge: hex('clientChallenge'),
      serviceChallenge: hex('serviceChallenge'),
      serviceKey: hex('servicePublicKey'),
    });
    expect(transcript.toString('hex')).toBe(fixture.issuerTranscript);
    expect(
      verifyMessage(
        publicKeyFromRaw(hex('issuerPublicKey')),
        clientSigningMessage(transcript),
        hex('issuerSignature'),
      ),
    ).toBe(true);
    expect(
      verifyMessage(
        publicKeyFromRaw(hex('servicePublicKey')),
        serviceSigningMessage(transcript),
        hex('issuerAcceptance'),
      ),
    ).toBe(true);
  });

  it('rejects every malformed fixed-width issuer transcript field', () => {
    const valid = {
      ...parts,
      harness: 'copilot' as const,
    };
    for (const parts of [
      { ...valid, issuerKeyId: Buffer.alloc(15) },
      { ...valid, issuerKeyVersion: 0 },
      { ...valid, issuerKeyVersion: 1.5 },
      { ...valid, issuerPublicKey: Buffer.alloc(31) },
      { ...valid, clientInstance: Buffer.alloc(15) },
      { ...valid, clientChallenge: Buffer.alloc(31) },
      { ...valid, serviceChallenge: Buffer.alloc(31) },
      { ...valid, serviceKey: Buffer.alloc(31) },
    ]) {
      expect(() => encodeIssuerTranscript(parts)).toThrow();
    }
  });

  it('refuses a profile that is not canonical lowercase', () => {
    expect(() => assertCanonicalProfile('alice')).not.toThrow();
    for (const profile of ['Alice', 'ALICE', 'alice.bob', '../escape', '', 'a'.repeat(33)]) {
      expect(() => assertCanonicalProfile(profile)).toThrow();
    }
  });

  it('derives a canonical durable profile from the session identifier', () => {
    const profile = deriveProfileId({ SESSION_ID: 'Session-With-UPPERCASE' });
    expect(profile).toMatch(/^session-[0-9a-f]{24}$/);
    expect(() => assertCanonicalProfile(profile)).not.toThrow();
    // A reload of the same session reuses the same durable profile.
    expect(deriveProfileId({ SESSION_ID: 'Session-With-UPPERCASE' })).toBe(profile);
  });
});

describe('bounded framing', () => {
  it('refuses an empty or oversized frame before allocating', () => {
    expect(() => encodeFrame(Buffer.alloc(0), 16)).toThrow(FrameError);
    expect(() => encodeFrame(Buffer.alloc(17), 16)).toThrow(FrameError);
    expect(() => decodeFrameLength(Buffer.from([0, 0, 0, 0]), 16)).toThrow(FrameError);
    expect(() => decodeFrameLength(Buffer.from([0, 0, 1, 0]), 16)).toThrow(FrameError);
  });

  it('reads one bounded frame and rejects an oversized declaration', async () => {
    const handlers = new Map<string, (value: never) => void>();
    const stream = {
      on(event: string, handler: (value: never) => void) {
        handlers.set(event, handler);
        return stream;
      },
    };
    const reader = new FrameReader(stream as never, 68);
    const pending = reader.read(64);
    handlers.get('data')?.(encodeFrame(Buffer.from('hello'), 64) as never);
    await expect(pending).resolves.toEqual(Buffer.from('hello'));

    const oversized = reader.read(4);
    handlers.get('data')?.(encodeFrame(Buffer.from('too long'), 64) as never);
    await expect(oversized).rejects.toBeInstanceOf(FrameError);
  });

  it('fails pending reads on stream errors, closure, overlap, and buffer overflow', async () => {
    for (const event of ['end', 'close'] as const) {
      const stream = new EventEmitter();
      const reader = new FrameReader(stream, 16);
      const pending = reader.read(8);
      stream.emit(event);
      await expect(pending).rejects.toMatchObject({ failure: 'closed' });
    }

    const failedStream = new EventEmitter();
    const failedReader = new FrameReader(failedStream, 16);
    const failed = failedReader.read(8);
    failedStream.emit('error', new Error('stream failed'));
    await expect(failed).rejects.toThrow('stream failed');

    const overlappingStream = new EventEmitter();
    const overlappingReader = new FrameReader(overlappingStream, 16);
    const first = overlappingReader.read(8);
    await expect(overlappingReader.read(8)).rejects.toThrow('already in flight');
    overlappingStream.emit('end');
    await expect(first).rejects.toBeInstanceOf(FrameError);

    const oversizedStream = new EventEmitter();
    const oversizedReader = new FrameReader(oversizedStream, 4);
    const oversized = oversizedReader.read(4);
    oversizedStream.emit('data', Buffer.alloc(5));
    await expect(oversized).rejects.toMatchObject({ failure: 'too-large' });

    const bufferedStream = new EventEmitter();
    const bufferedReader = new FrameReader(bufferedStream, 8);
    bufferedStream.emit('data', Buffer.from([0, 0]));
    expect(() => bufferedReader.setBufferLimit(1)).toThrow(FrameError);
  });
});

describe('agent tool surface', () => {
  it('registers every tool explicitly with no wildcard', () => {
    const names = konclaveTools.map((tool) => tool.name);
    expect(new Set(names).size).toBe(names.length);
    expect(names.sort()).toEqual([...toolOperations].sort());
    expect(names).not.toContain('*');
    expect(names).not.toContain('confirm_short_code_pairing');
    expect(isKnownOperation('confirm_short_code_pairing')).toBe(true);
    for (const tool of konclaveTools) {
      expect(tool.parameters.type).toBe('object');
      expect(isKnownOperation(tool.name)).toBe(true);
    }
    const send = konclaveTools.find((tool) => tool.name === 'send_message');
    const sendProperties = send?.parameters.properties;
    expect(sendProperties).toBeTypeOf('object');
    expect(sendProperties).not.toBeNull();
    expect(
      Object.prototype.hasOwnProperty.call(sendProperties, 'collaboration_authorization'),
    ).toBe(false);
  });

  it('maps a tool call onto the operation of the same name', async () => {
    const request = vi.fn().mockResolvedValue({ conversation_id: 'ab' });
    const prepareArguments = vi.fn((operation, args) =>
      operation === 'send_message'
        ? {
            ...(args as Record<string, unknown>),
            collaboration_authorization: 'aa'.repeat(16),
          }
        : args,
    );
    const tools = createKonclaveTools({ client: stubClient(request), prepareArguments });
    const send = tools.find((tool) => tool.name === 'send_message');
    expect(send?.defer).toBe('never');
    expect(
      tools.filter((tool) => tool.name !== 'send_message').every((tool) => tool.defer === 'auto'),
    ).toBe(true);
    const invocation = {
      sessionId: 'session-a',
      toolCallId: 'tool-call-a',
      toolName: 'send_message',
      arguments: {},
    };

    await send?.handler({ conversation_id: 'ab', message_id: 'cd', text: 'hi' }, invocation);
    await send?.handler({ conversation_id: 'ab', message_id: 'cd', text: 'hi' }, invocation);
    await send?.handler(
      { conversation_id: 'ab', message_id: 'cd', text: 'hi' },
      { ...invocation, sessionId: 'a', toolCallId: 'b\0c' },
    );
    await send?.handler(
      { conversation_id: 'ab', message_id: 'cd', text: 'hi' },
      { ...invocation, sessionId: 'a\0b', toolCallId: 'c' },
    );

    expect(request).toHaveBeenCalledWith(
      'send_message',
      {
        conversation_id: 'ab',
        message_id: 'cd',
        text: 'hi',
        collaboration_authorization: 'aa'.repeat(16),
      },
      {
        deadlineMs: expect.any(Number),
        requestId: expect.any(Buffer),
      },
    );
    expect(prepareArguments).toHaveBeenCalledWith('send_message', {
      conversation_id: 'ab',
      message_id: 'cd',
      text: 'hi',
    });
    expect(request.mock.calls[0]?.[2]).toEqual(request.mock.calls[1]?.[2]);
    expect(request.mock.calls[2]?.[2]).not.toEqual(request.mock.calls[3]?.[2]);
    await expect(
      send?.handler(
        { conversation_id: 'ab', message_id: 'cd', text: 'hi' },
        { ...invocation, toolCallId: '' },
      ),
    ).resolves.toMatchObject({
      resultType: 'failure',
      textResultForLlm: expect.stringContaining('stage=tool_invocation code=invalid_request'),
    });

    const identity = tools.find((tool) => tool.name === 'get_identity');
    await identity?.handler(undefined);
    expect(prepareArguments).toHaveBeenCalledWith('get_identity', {});
    expect(request).toHaveBeenCalledWith('get_identity', {}, expect.any(Number));
  });

  it('returns explicit opaque SDK failures for preparation and dispatch errors', async () => {
    const request = vi
      .fn()
      .mockRejectedValue(
        new LocalServiceError('PRIVATE-OPERATION-AND-CREDENTIAL', 'profile_unavailable'),
      );
    const tools = createKonclaveTools({ client: stubClient(request) });
    const identity = tools.find((tool) => tool.name === 'get_identity');
    const failure = await identity?.handler({});
    expect(failure).toEqual({
      resultType: 'failure',
      textResultForLlm: expect.stringContaining('stage=tool_dispatch code=profile_unavailable'),
      error: expect.stringContaining('stage=tool_dispatch code=profile_unavailable'),
    });
    expect(JSON.stringify(failure)).not.toContain('PRIVATE');

    request.mockClear();
    const rejected = createKonclaveTools({
      client: stubClient(request),
      prepareArguments() {
        throw new Error('PRIVATE-POLICY-ARGUMENTS');
      },
    }).find((tool) => tool.name === 'get_identity');
    const preparationFailure = await rejected?.handler({});
    expect(preparationFailure).toMatchObject({
      resultType: 'failure',
      textResultForLlm: expect.stringContaining('stage=tool_arguments code=unclassified_failure'),
    });
    expect(JSON.stringify(preparationFailure)).not.toContain('PRIVATE');
    expect(request).not.toHaveBeenCalled();
  });
});

describe('deterministic commands', () => {
  it('renders correlated client failures without operation names or exception text', async () => {
    const failure = new LocalServiceError('PRIVATE-OPERATION', 'profile_unavailable');
    attachLocalFailure(failure, {
      stage: 'response_decode',
      code: 'profile_unavailable',
      connectionReference: '0123456789abcdef',
      requestSequence: 3,
    });
    const lines: string[] = [];
    const command = createCommands({
      client: stubClient(vi.fn().mockRejectedValue(failure)),
      output: {
        write(line) {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('identity'));

    expect(lines).toEqual([
      'Konclave local failure: stage=response_decode code=profile_unavailable ' +
        'connection=0123456789abcdef request=3. ' +
        'An interrupted request may have committed; reconcile using its original identifiers.',
    ]);
    expect(lines.join('\n')).not.toContain('PRIVATE');
  });

  it('bounds parsed arguments', () => {
    expect(parseCommandArguments('  status  ')).toEqual(['status']);
    expect(parseCommandArguments('')).toEqual([]);
    expect(() => parseCommandArguments('a '.repeat(8))).toThrow();
    expect(() => parseCommandArguments('x'.repeat(129))).toThrow();
  });

  it('defaults to concise output and toggles verbose details for this command session', async () => {
    const request = vi.fn().mockResolvedValue(serviceStatus());
    const lines: string[] = [];
    const command = createCommands({
      client: stubClient(request),
      output: {
        write(line) {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('status'));
    expect(lines).toEqual([
      'status: relay configured; delivery healthy; authorization AccountTrusted (same-account trust); pending 0',
    ]);

    lines.length = 0;
    await command?.handler(commandContext('output verbose'));
    await command?.handler(commandContext('status'));
    expect(lines[0]).toBe('output: verbose');
    expect(lines).toContain('profile: session-test');
    expect(lines).toContain(`device: ${'aa'.repeat(32)}`);
    expect(lines.join('\n')).toContain('no same-user isolation');

    lines.length = 0;
    await command?.handler(commandContext('output normal'));
    await command?.handler(commandContext('status'));
    expect(lines).toEqual([
      'output: normal',
      'status: relay configured; delivery healthy; authorization AccountTrusted (same-account trust); pending 0',
    ]);
  });

  it('keeps normal pairing handoff and policy status concise', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'create_pairing_capability') {
        return {
          pairing: pairingStatus(),
          capability: 'pairing_capability-1',
        };
      }
      if (operation === 'list_conversations') {
        return {
          conversation_ids: [conversationId],
          active_conversation_id: conversationId,
        };
      }
      if (operation === 'get_collaboration_policy_status') {
        return {
          conversation_id: conversationId,
          active_policy: null,
        };
      }
      throw new Error('unexpected operation');
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createCommands({
      client: stubClient(request),
      output: {
        write(line, options) {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext('pair'));
    await command?.handler(commandContext('policy status'));

    expect(entries).toEqual([
      {
        line: `pairing ${pairingId}: joiner_awaiting_invitation`,
        options: undefined,
      },
      { line: 'capability:', options: undefined },
      { line: 'pairing_capability-1', options: { ephemeral: true } },
      {
        line: `policy inactive: conversation ${conversationId}`,
        options: undefined,
      },
    ]);
  });

  it('keeps normal send output concise while preserving its retry identifier', async () => {
    const messageId = '88'.repeat(16);
    const request = vi.fn(async (operation: string, payload: unknown) => {
      if (operation === 'send_message') {
        return {
          conversation_id: conversationId,
          message_id: messageId,
          sender_counter: 1,
          cursor: 8,
        };
      }
      if (operation === 'set_active_conversation') {
        return {
          active_conversation_id:
            typeof payload === 'object' && payload !== null && 'conversation_id' in payload
              ? payload.conversation_id
              : null,
        };
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createCommands({
      client: stubClient(request),
      output: {
        write(line) {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(
      commandContext(`send ${conversationId} ${messageId} -- concise message`),
    );

    expect(lines).toEqual([
      `message ${messageId}: sending; reuse this identifier to retry`,
      `sent ${messageId}: conversation ${conversationId}; cursor 8`,
    ]);
  });

  it('renders status from the client without any model turn', async () => {
    const request = vi.fn().mockResolvedValue(
      serviceStatus({
        profile: 'session-0123456789abcdef01234567',
        deviceId: 'ffee',
      }),
    );
    const lines: string[] = [];
    const commands = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    });

    await commands[0]?.handler(commandContext('status'));

    expect(request).toHaveBeenCalledWith('service.status', {});
    expect(lines.some((line) => line.includes('session-0123456789abcdef01234567'))).toBe(true);
    expect(lines.some((line) => line.includes('relay configured: yes'))).toBe(true);
    expect(lines.some((line) => line.includes('authorization provider: AccountTrusted'))).toBe(
      true,
    );
    expect(lines.some((line) => line.includes('global 3/256'))).toBe(true);
  });

  it('reports an unknown subcommand without throwing into the session', async () => {
    const lines: string[] = [];
    const commands = createKonclaveCommands({
      client: stubClient(),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    });

    await expect(
      commands[0]?.handler({
        ...commandContext('launch-missiles'),
      }),
    ).resolves.toBeUndefined();
    expect(lines.join('\n')).toContain('unknown subcommand');
  });

  it('executes core read and delivery-control commands without creating a model turn', async () => {
    const request = vi.fn(async (operation: string, payload: unknown) => {
      switch (operation) {
        case 'get_identity':
          return { device_id: 'aa'.repeat(32) };
        case 'list_conversations':
          return { conversation_ids: [] };
        case 'set_active_conversation':
          return {
            active_conversation_id:
              typeof payload === 'object' &&
              payload !== null &&
              'conversation_id' in payload &&
              typeof payload.conversation_id === 'string'
                ? payload.conversation_id
                : '',
          };
        case 'set_auto_delivery':
          return {};
        case 'service.status':
          return serviceStatus({
            deviceId: 'bb'.repeat(32),
            relayConfigured: false,
            watchedConversations: 1,
            pendingEvents: 2,
            claimedEvents: 3,
            deliveryDegraded: true,
          });
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    for (const args of [
      '',
      'help',
      'status',
      'identity',
      'conversations',
      `use ${'01'.repeat(32)}`,
      `mute ${'01'.repeat(32)}`,
      `unmute ${'01'.repeat(32)}`,
    ]) {
      await command?.handler(commandContext(args));
    }

    expect(lines.join('\n')).toContain('Konclave commands');
    expect(lines.join('\n')).toContain('delivery: degraded');
    expect(lines.join('\n')).toContain('no conversations yet');
    expect(lines.join('\n')).toContain(`active conversation selected: ${'01'.repeat(32)}`);
    expect(request).toHaveBeenCalledWith('set_active_conversation', {
      conversation_id: '01'.repeat(32),
    });
    expect(request).toHaveBeenCalledWith('set_auto_delivery', {
      conversation_id: '01'.repeat(32),
      enabled: false,
    });
    expect(request).toHaveBeenCalledWith('set_auto_delivery', {
      conversation_id: '01'.repeat(32),
      enabled: true,
    });
    expect(
      request.mock.calls.filter(([operation]) => operation === 'set_active_conversation'),
    ).toHaveLength(1);
    expect(
      request.mock.calls.filter(([operation]) => operation === 'set_auto_delivery'),
    ).toHaveLength(2);
  });

  it('reads the wake mode for delivery and treats muted conversations as requests', async () => {
    const reply = vi.fn();
    const wakeClient = stubClient(reply);
    reply.mockResolvedValueOnce({ wake: 'all', delivery_enabled: true });
    await expect(readConversationWake(wakeClient, '01'.repeat(32))).resolves.toBe('all');
    reply.mockResolvedValueOnce({ wake: 'all', delivery_enabled: false });
    await expect(readConversationWake(wakeClient, '01'.repeat(32))).resolves.toBe('requests');
    reply.mockResolvedValueOnce({ wake: 'loud', delivery_enabled: true });
    await expect(readConversationWake(wakeClient, '01'.repeat(32))).rejects.toThrow('malformed');
    reply.mockResolvedValueOnce({ wake: 'all' });
    await expect(readConversationWake(wakeClient, '01'.repeat(32))).rejects.toThrow('malformed');
    expect(reply).toHaveBeenCalledWith('get_conversation_wake', {
      conversation_id: '01'.repeat(32),
    });
  });

  it('shows and sets a conversation wake mode through deterministic commands', async () => {
    const conversationId = '01'.repeat(32);
    const request = vi.fn(async (operation: string, payload: unknown) => {
      switch (operation) {
        case 'get_conversation_wake':
          return { conversation_id: conversationId, wake: 'requests', delivery_enabled: true };
        case 'set_conversation_wake':
          return {
            conversation_id: conversationId,
            wake: isRecordPayload(payload) ? payload.wake : undefined,
            delivery_enabled: true,
          };
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`wake ${conversationId}`));
    await command?.handler(commandContext(`wake ${conversationId} all`));
    await command?.handler(commandContext(`wake ${conversationId} loud`));

    expect(request).toHaveBeenCalledWith('get_conversation_wake', {
      conversation_id: conversationId,
    });
    expect(request).toHaveBeenCalledWith('set_conversation_wake', {
      conversation_id: conversationId,
      wake: 'all',
    });
    expect(request).toHaveBeenCalledTimes(2);
    const output = lines.join('\n');
    expect(output).toContain('wake for');
    expect(output).toContain('only policy-authorized requests start turns');
    expect(output).toContain('no reply or work authority');
    expect(output).toContain('/konclave wake [conversation] [requests|all]');
  });

  it('lists, aliases, and reconnects trusted devices without exposing agent tools', async () => {
    const request = vi.fn(async (operation: string, payload: unknown) => {
      switch (operation) {
        case 'list_trusted_devices':
          return {
            devices: [
              {
                alias: 'alienware',
                device_id: joinerDeviceId,
                status: 'active',
              },
            ],
          };
        case 'set_trusted_device_alias':
          return {
            alias: 'alienware',
            device_id: joinerDeviceId,
            decision: 'inserted',
          };
        case 'start_repeat_pairing':
          return repeatPairingStatus();
        case 'sync_repeat_pairing':
          return repeatPairingStatus({
            phase: 'completed',
            pairing_id: pairingId,
          });
        case 'set_active_conversation':
          return {
            active_conversation_id:
              typeof payload === 'object' && payload !== null && 'conversation_id' in payload
                ? payload.conversation_id
                : null,
          };
        default:
          throw new Error(`unexpected operation ${operation}`);
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
      nowUnixMilliseconds: () => 1_900_000_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
    })[0];

    await command?.handler(commandContext('devices'));
    await command?.handler(commandContext(`device alias ${joinerDeviceId} alienware`));
    await command?.handler(commandContext('new alienware'));

    expect(lines.join('\n')).toContain(`alienware: active; ${joinerDeviceId}`);
    expect(lines.join('\n')).toContain(`connected alienware: ${conversationId}`);
    expect(request).toHaveBeenCalledWith('set_trusted_device_alias', {
      device_id: joinerDeviceId,
      alias: 'alienware',
    });
    expect(request).toHaveBeenCalledWith('start_repeat_pairing', {
      alias: 'alienware',
    });
    expect(toolOperations).not.toContain('set_trusted_device_alias');
    expect(toolOperations).not.toContain('start_repeat_pairing');
    expect(isKnownOperation('set_trusted_device_alias')).toBe(true);
    expect(isKnownOperation('start_repeat_pairing')).toBe(true);
  });

  it('renders empty and incompatible trusted-device states', async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce({ devices: [] })
      .mockResolvedValueOnce({
        devices: [
          {
            alias: 'legacy-device',
            device_id: joinerDeviceId,
            status: 'unsupported',
          },
        ],
      });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('devices'));
    await command?.handler(commandContext('devices'));

    expect(lines.join('\n')).toContain('trusted devices: none');
    expect(lines.join('\n')).toContain(`legacy-device: unsupported; ${joinerDeviceId}`);
  });

  it('renders a trusted-device rename result', async () => {
    const request = vi.fn().mockResolvedValue({
      alias: 'workstation',
      device_id: joinerDeviceId,
      decision: 'renamed',
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`device alias ${joinerDeviceId} workstation`));

    expect(lines.join('\n')).toContain(`trusted device workstation: renamed; ${joinerDeviceId}`);
  });

  it('resumes and cancels repeat-pairing operations deterministically', async () => {
    const request = vi.fn(async (operation: string, payload: unknown) => {
      switch (operation) {
        case 'get_repeat_pairing_status':
          return repeatPairingStatus({
            phase: 'completed',
            pairing_id: pairingId,
          });
        case 'set_active_conversation':
          return {
            active_conversation_id:
              typeof payload === 'object' && payload !== null && 'conversation_id' in payload
                ? payload.conversation_id
                : null,
          };
        case 'cancel_repeat_pairing':
          return repeatPairingStatus({ phase: 'cancelled' });
        default:
          throw new Error(`unexpected operation ${operation}`);
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
      nowUnixMilliseconds: () => 1_900_000_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
    })[0];

    await command?.handler(commandContext(`repeat ${repeatPairingOperationId}`));
    await command?.handler(commandContext(`cancel-repeat ${repeatPairingOperationId}`));

    expect(lines.join('\n')).toContain(`connected: ${conversationId}`);
    expect(lines.join('\n')).toContain(`repeat connection ${repeatPairingOperationId}: cancelled`);
  });

  it('rejects noncanonical aliases and reports repeat-pairing expiry', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'start_repeat_pairing') {
        return repeatPairingStatus({ deadline_unix_seconds: 1_900_000_000 });
      }
      throw new Error(`unexpected operation ${operation}`);
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
      nowUnixMilliseconds: () => 1_900_000_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
    })[0];

    await command?.handler(commandContext(`device alias ${joinerDeviceId} Alienware`));
    await command?.handler(commandContext('new Alienware'));
    await command?.handler(commandContext('new alienware'));

    expect(lines.join('\n')).toContain('device alias must contain 1-32 lowercase letters');
    expect(lines.join('\n')).toContain('repeat connection');
    expect(lines.join('\n')).toContain('timed out');
    expect(request).toHaveBeenCalledTimes(1);
  });

  it('manages collaboration policies through deterministic nested commands', async () => {
    const proposalId = '55'.repeat(16);
    const replacementProposalId = '56'.repeat(16);
    const policyDigest = '66'.repeat(32);
    const messageId = '77'.repeat(16);
    const source = '{"apiVersion":"konclave.dev/v1"}';
    const peerGuidance = `${'g'.repeat(2_050)}guidance-tail`;
    const request = vi.fn(async (operation: string, payload: unknown) => {
      const record =
        typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
      switch (operation) {
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: conversationId,
          };
        case 'get_collaboration_policy_status':
          return {
            conversation_id: conversationId,
            active_policy: {
              policy_digest: policyDigest,
              name: 'contract-alignment',
              activated_at_unix_milliseconds: '18446744073709551615',
              statements: [
                {
                  statement_id: 'conversation-reply',
                  effect: 'allow',
                  action: 'conversation.reply',
                  resource: null,
                },
              ],
              required_harness_claims: ['harness.session-identity'],
              limits: {
                duration_milliseconds: '18446744073709551615',
                turns: '18446744073709551615',
                tokens: '18446744073709551615',
                concurrent_requests: 1,
              },
            },
          };
        case 'inspect_collaboration_policy_proposal':
          return {
            conversation_id: conversationId,
            proposal_id: record.proposal_id,
            policy_digest: policyDigest,
            replaces_policy_digest: null,
            proposer_device_id: '88'.repeat(32),
            message_id: '89'.repeat(16),
            relay_cursor: 3,
            name: 'peer-contract-alignment',
            untrusted_guidance: peerGuidance,
            statements: [
              {
                statement_id: 'conversation-reply',
                effect: 'allow',
                action: 'conversation.reply',
                resource: null,
              },
              {
                statement_id: 'session-work',
                effect: 'allow',
                action: 'session.work',
                resource: null,
              },
            ],
            required_harness_claims: ['harness.session-identity'],
            limits: {
              duration_milliseconds: null,
              turns: null,
              tokens: null,
              concurrent_requests: 1,
            },
          };
        case 'propose_collaboration_policy_source':
        case 'resume_collaboration_policy_proposal':
        case 'accept_collaboration_policy':
        case 'reject_collaboration_policy':
          return {
            conversation_id: conversationId,
            proposal_id: record.proposal_id,
            policy_digest: policyDigest,
            message_id: messageId,
            cursor: 1,
            local_binding_changed: true,
          };
        case 'revoke_collaboration_policy':
          return {
            conversation_id: conversationId,
            proposal_id: null,
            policy_digest: policyDigest,
            message_id: record.message_id,
            cursor: 2,
            local_binding_changed: true,
          };
        default:
          throw new Error(`unexpected operation: ${operation}`);
      }
    });
    const readPolicySource = vi.fn().mockResolvedValue(source);
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      readPolicySource,
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    for (const args of [
      'policy help',
      'policy status',
      `policy propose ${proposalId} -- policy examples/contract.json`,
      `policy resume ${proposalId}`,
      `policy inspect ${proposalId}`,
      `policy replace ${policyDigest} ${replacementProposalId} -- policy examples/replacement.json`,
      `policy accept ${proposalId} ${policyDigest}`,
      `policy reject ${replacementProposalId} ${policyDigest}`,
      `policy revoke ${policyDigest} ${messageId}`,
    ]) {
      await command?.handler(commandContext(args));
    }

    expect(readPolicySource).toHaveBeenNthCalledWith(1, 'policy examples/contract.json');
    expect(readPolicySource).toHaveBeenNthCalledWith(2, 'policy examples/replacement.json');
    expect(request).toHaveBeenCalledWith('inspect_collaboration_policy_proposal', {
      conversation_id: conversationId,
      proposal_id: proposalId,
    });
    expect(request).toHaveBeenCalledWith(
      'resume_collaboration_policy_proposal',
      {
        conversation_id: conversationId,
        proposal_id: proposalId,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'propose_collaboration_policy_source',
      {
        conversation_id: conversationId,
        proposal_id: proposalId,
        source,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'propose_collaboration_policy_source',
      {
        conversation_id: conversationId,
        proposal_id: replacementProposalId,
        source,
        replaces_policy_digest: policyDigest,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'accept_collaboration_policy',
      {
        conversation_id: conversationId,
        proposal_id: proposalId,
        policy_digest: policyDigest,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'reject_collaboration_policy',
      {
        conversation_id: conversationId,
        proposal_id: replacementProposalId,
        policy_digest: policyDigest,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'revoke_collaboration_policy',
      {
        conversation_id: conversationId,
        message_id: messageId,
        policy_digest: policyDigest,
      },
      { requestId: expect.any(Buffer) },
    );
    expect(lines.join('\n')).toContain('policy: contract-alignment');
    expect(lines.join('\n')).toContain('18446744073709551615');
    expect(lines.join('\n')).toContain('peer-proposed guidance (UNTRUSTED; review as data)');
    expect(lines.join('\n')).toContain('guidance-tail');
    expect(lines.join('\n')).toContain('statement conversation-reply: allow conversation.reply');
    expect(lines.join('\n')).toContain('statement session-work: allow session.work');
    expect(lines.join('\n')).toContain('not a sandbox or exactly-once guarantee');
    expect(lines.join('\n')).toContain('local binding changed: yes');
  });

  it('creates a bounded ephemeral pairing capability', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation !== 'create_pairing_capability') {
        throw new Error('unexpected operation');
      }
      return {
        pairing: pairingStatus({ requested_role: 'administrator' }),
        capability: 'pairing_capability-1',
      };
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext('pair administrator'));

    expect(request).toHaveBeenCalledWith('create_pairing_capability', {
      requested_role: 'administrator',
    });
    expect(entries.some((entry) => entry.line === `pairing: ${pairingId}`)).toBe(true);
    expect(entries).toContainEqual({
      line: 'pairing_capability-1',
      options: { ephemeral: true },
    });
  });

  it('creates a six-digit code and requires explicit SAS confirmation', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'create_short_code_pairing':
          return {
            code: '654321',
            verification: shortCodeStatus(),
          };
        case 'sync_short_code_pairing':
          return {
            verification: shortCodeStatus({
              phase: 'creator_awaiting_confirmation',
              peer_device_id: inviterDeviceId,
              sas: shortCodeSas,
            }),
            processed_stages: 3,
          };
        default:
          throw new Error(`unexpected operation: ${operation}`);
      }
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext('connect --short'));

    expect(request).toHaveBeenCalledWith('create_short_code_pairing', {});
    expect(request).toHaveBeenCalledWith('sync_short_code_pairing', {
      attempt_id: shortCodeAttemptId,
    });
    expect(request).not.toHaveBeenCalledWith('confirm_short_code_pairing', expect.anything());
    expect(entries).toContainEqual({
      line: 'six-digit pairing code: 654321; expires 2026-08-27T04:36:28.000Z (Unix second 1787805388)',
      options: { ephemeral: true },
    });
    expect(entries.map(({ line }) => line).join('\n')).toContain(
      `confirm only if every value matches: /konclave verify ${shortCodeAttemptId} ${inviterDeviceId} ${shortCodeSas}`,
    );
  });

  it('claims a six-digit code without treating it as a bearer token', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'claim_short_code_pairing':
          return shortCodeStatus({
            local_role: 'claimant',
            phase: 'claimant_awaiting_response',
            local_device_id: inviterDeviceId,
          });
        case 'sync_short_code_pairing':
          return {
            verification: shortCodeStatus({
              local_role: 'claimant',
              phase: 'claimant_awaiting_confirmation',
              local_device_id: inviterDeviceId,
              peer_device_id: joinerDeviceId,
              sas: shortCodeSas,
            }),
            processed_stages: 2,
          };
        default:
          throw new Error(`unexpected operation: ${operation}`);
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('connect 654321'));

    expect(request).toHaveBeenCalledWith('claim_short_code_pairing', { code: '654321' });
    expect(request).not.toHaveBeenCalledWith('redeem_pairing_rendezvous', expect.anything());
    expect(lines.join('\n')).toContain('code accepted for OPAQUE; no authority granted');
    expect(lines.join('\n')).toContain(`short authentication string: ${shortCodeSas}`);
  });

  it('confirms exact short-code values before completing the existing pairing', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'confirm_short_code_pairing':
          return shortCodeStatus({
            phase: 'creator_awaiting_confirmation',
            peer_device_id: inviterDeviceId,
            sas: shortCodeSas,
            local_confirmed: true,
          });
        case 'sync_short_code_pairing':
          return {
            verification: shortCodeStatus({
              phase: 'creator_completed',
              peer_device_id: inviterDeviceId,
              sas: shortCodeSas,
              local_confirmed: true,
              peer_confirmed: true,
              pairing_id: pairingId,
            }),
            processed_stages: 3,
          };
        case 'get_pairing_status':
          return pairingStatus({
            phase: 'completed',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          });
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: null,
          };
        case 'set_active_conversation':
          return { active_conversation_id: conversationId };
        default:
          throw new Error(`unexpected operation: ${operation}`);
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(
      commandContext(`verify ${shortCodeAttemptId} ${inviterDeviceId} ${shortCodeSas}`),
    );

    expect(request).toHaveBeenCalledWith('confirm_short_code_pairing', {
      attempt_id: shortCodeAttemptId,
      peer_device_id: inviterDeviceId,
      sas: shortCodeSas,
    });
    expect(request).toHaveBeenCalledWith('get_pairing_status', { pairing_id: pairingId });
    expect(lines).toContain(`connected: ${conversationId}`);
  });

  it('shows and cancels a short-code verification without confirmation', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'get_short_code_pairing_status') {
        return shortCodeStatus();
      }
      if (operation === 'cancel_short_code_pairing') {
        return shortCodeStatus({ phase: 'cancelled' });
      }
      throw new Error(`unexpected operation: ${operation}`);
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`verification ${shortCodeAttemptId}`));
    await command?.handler(commandContext(`cancel-verification ${shortCodeAttemptId}`));

    expect(lines).toContain(
      `verification ${shortCodeAttemptId}: creator_awaiting_claim; no authority granted`,
    );
    expect(lines).toContain(`verification ${shortCodeAttemptId}: cancelled`);
    expect(request).not.toHaveBeenCalledWith('confirm_short_code_pairing', expect.anything());
  });

  it('rejects malformed short-code command responses and confirmation mismatches', async () => {
    const scenarios: ReadonlyArray<{
      readonly args: string;
      readonly request: (operation: string) => Promise<unknown>;
      readonly expected: string;
    }> = [
      {
        args: 'connect --short',
        request: async (operation) =>
          operation === 'service.status'
            ? serviceStatus()
            : { code: '12345', verification: shortCodeStatus() },
        expected: 'pairing code must contain exactly six decimal digits',
      },
      {
        args: 'connect 123456',
        request: async (operation) =>
          operation === 'service.status'
            ? serviceStatus()
            : shortCodeStatus({ local_confirmed: 'yes' }),
        expected: 'short-code pairing response is malformed',
      },
      {
        args: `verification ${shortCodeAttemptId}`,
        request: async () => shortCodeStatus({ local_role: 'unknown' }),
        expected: 'short-code state is malformed',
      },
      {
        args: 'connect --short',
        request: async (operation) => {
          if (operation === 'service.status') {
            return serviceStatus();
          }
          if (operation === 'create_short_code_pairing') {
            return { code: '123456', verification: shortCodeStatus() };
          }
          return { verification: shortCodeStatus(), processed_stages: -1 };
        },
        expected: 'short-code sync response is malformed',
      },
      {
        args: `verify ${shortCodeAttemptId} ${inviterDeviceId} ${shortCodeSas}`,
        request: async (operation) =>
          operation === 'service.status'
            ? serviceStatus()
            : shortCodeStatus({
                peer_device_id: joinerDeviceId,
                sas: shortCodeSas,
                local_confirmed: true,
              }),
        expected: 'confirmed different short-code values',
      },
    ];

    for (const scenario of scenarios) {
      const lines: string[] = [];
      const command = createKonclaveCommands({
        client: stubClient(vi.fn(scenario.request)),
        nowUnixMilliseconds: () => 1_787_805_000_000,
        sleep: vi.fn().mockResolvedValue(undefined),
        output: {
          write: (line) => {
            lines.push(line);
          },
        },
      })[0];
      await command?.handler(commandContext(scenario.args));
      expect(lines.join('\n')).toContain(scenario.expected);
    }
  });

  it('completes the joiner side of an AccountTrusted connection', async () => {
    let syncCount = 0;
    const sleep = vi.fn().mockResolvedValue(undefined);
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'create_pairing_rendezvous':
          return {
            pairing: pairingStatus(),
            token: pairingToken,
          };
        case 'sync_pairing':
          syncCount += 1;
          if (syncCount === 1) {
            return {
              pairing: pairingStatus(),
              processed_records: 0,
            };
          }
          return syncCount === 2
            ? {
                pairing: pairingStatus({
                  phase: 'joiner_awaiting_inviter_authorization',
                  inviter_device_id: inviterDeviceId,
                  conversation_id: conversationId,
                  granted_role: 'member',
                }),
                processed_records: 1,
              }
            : {
                pairing: pairingStatus({
                  phase: 'completed',
                  inviter_device_id: inviterDeviceId,
                  conversation_id: conversationId,
                  granted_role: 'member',
                }),
                processed_records: 1,
              };
        case 'authorize_pairing_inviter':
          return pairingStatus({
            phase: 'joiner_awaiting_welcome',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
            completion_deadline_unix_seconds: 1_787_806_000,
          });
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: null,
          };
        case 'set_active_conversation':
          return { active_conversation_id: conversationId };
        default:
          throw new Error('unexpected operation');
      }
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep,
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext('connect'));

    expect(request).toHaveBeenCalledWith('create_pairing_rendezvous', {});
    expect(request).toHaveBeenCalledWith(
      'authorize_pairing_inviter',
      {
        pairing_id: pairingId,
        inviter_device_id: inviterDeviceId,
        conversation_id: conversationId,
        granted_role: 'member',
      },
      {
        deadlineMs: expect.any(Number),
      },
    );
    expect(entries).toContainEqual({
      line: pairingToken,
      options: { ephemeral: true },
    });
    expect(entries.map((entry) => entry.line).join('\n')).toContain(
      'waiting for the other session to run /konclave connect <token-or-uri>',
    );
    expect(entries.some((entry) => entry.line === `connected: ${conversationId}`)).toBe(true);
    expect(entries.map((entry) => entry.line).join('\n')).toContain(
      'no independent identity verification',
    );
    expect(entries).toContainEqual({
      line: 'connect: waiting for the other session to redeem the token; 6m 28s remaining',
      options: { ephemeral: true },
    });
    expect(entries.map((entry) => entry.line).join('\n')).toContain(
      'connect: waiting for the inviter to publish the encrypted Welcome',
    );
    expect(sleep).toHaveBeenCalledWith(500);
  });

  it('completes the inviter side of an AccountTrusted connection', async () => {
    let syncCount = 0;
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'redeem_pairing_rendezvous':
          return pairingStatus({
            local_role: 'inviter',
            phase: 'inviter_awaiting_authorization',
          });
        case 'create_conversation':
          return { conversation_id: conversationId, routing_id: '55'.repeat(32), epoch: 0 };
        case 'authorize_pairing_joiner':
          return pairingStatus({
            local_role: 'inviter',
            phase: 'inviter_awaiting_join_proof',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          });
        case 'sync_pairing':
          syncCount += 1;
          return {
            pairing: pairingStatus({
              local_role: 'inviter',
              phase: syncCount === 1 ? 'inviter_awaiting_completion' : 'completed',
              inviter_device_id: inviterDeviceId,
              conversation_id: conversationId,
              granted_role: 'member',
              completion_deadline_unix_seconds: 1_787_806_000,
            }),
            processed_records: 1,
          };
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: null,
          };
        case 'set_active_conversation':
          return { active_conversation_id: conversationId };
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`connect konclave://pair/${pairingToken.toLowerCase()}`));

    expect(request).toHaveBeenCalledWith('redeem_pairing_rendezvous', {
      token: pairingToken,
    });
    expect(request).toHaveBeenCalledWith('create_conversation', {});
    expect(request).toHaveBeenCalledWith(
      'authorize_pairing_joiner',
      {
        pairing_id: pairingId,
        conversation_id: conversationId,
        granted_role: 'member',
      },
      {
        deadlineMs: expect.any(Number),
      },
    );
    expect(lines).toContain(`connected: ${conversationId}`);
    expect(lines.join('\n')).toContain(
      'connect: waiting for the other session to publish its join proof',
    );
  });

  it('copies a compact token without echo and clears it explicitly', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'create_pairing_rendezvous':
          return {
            pairing: pairingStatus({
              phase: 'completed',
              inviter_device_id: inviterDeviceId,
              conversation_id: conversationId,
              granted_role: 'member',
            }),
            token: pairingToken,
          };
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: null,
          };
        case 'set_active_conversation':
          return { active_conversation_id: conversationId };
        default:
          throw new Error('unexpected operation');
      }
    });
    const clipboard = {
      writeToken: vi.fn().mockResolvedValue({ copied: true, providers: ['windows'] as const }),
      clear: vi.fn().mockResolvedValue(true),
    };
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      clipboard,
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('connect --copy'));
    await command?.handler(commandContext('clipboard clear'));
    await command?.handler(commandContext('clipboard clear'));

    expect(clipboard.writeToken).toHaveBeenCalledWith(pairingToken);
    expect(clipboard.clear).toHaveBeenCalledTimes(1);
    expect(clipboard.clear).toHaveBeenCalledWith({
      copied: true,
      providers: ['windows'],
    });
    expect(lines.join('\n')).toContain('pairing token copied (26 characters); token not echoed');
    expect(lines.join('\n')).toContain('one-time bearer secret; expires 2026-');
    expect(lines.join('\n')).toContain(
      'clipboard: cleared the pairing token copied by this session',
    );
    expect(lines.join('\n')).toContain('clipboard: no pairing token was copied by this session');
    expect(lines).not.toContain(pairingToken);
  });

  it('keeps clear available when clipboard copy completion is indeterminate', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'create_pairing_rendezvous') {
        return {
          pairing: pairingStatus({
            phase: 'completed',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          }),
          token: pairingToken,
        };
      }
      if (operation === 'list_conversations') {
        return {
          conversation_ids: [conversationId],
          active_conversation_id: null,
        };
      }
      if (operation === 'set_active_conversation') {
        return { active_conversation_id: conversationId };
      }
      throw new Error('unexpected operation');
    });
    const clipboard = {
      writeToken: vi.fn().mockResolvedValue({ copied: false, providers: ['wayland'] as const }),
      clear: vi.fn().mockResolvedValue(true),
    };
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      clipboard,
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext('connect --copy'));
    await command?.handler(commandContext('clipboard clear'));

    expect(entries.map(({ line }) => line).join('\n')).toContain(
      'clipboard copy could not be confirmed',
    );
    expect(entries).toContainEqual({
      line: pairingToken,
      options: { ephemeral: true },
    });
    expect(clipboard.clear).toHaveBeenCalledTimes(1);
  });

  it('renders an accessible QR handoff and degrades to raw output when non-interactive', async () => {
    const completed = {
      pairing: pairingStatus({
        phase: 'completed',
        inviter_device_id: inviterDeviceId,
        conversation_id: conversationId,
        granted_role: 'member',
      }),
      token: pairingToken,
    };
    const request = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'create_pairing_rendezvous') {
        return completed;
      }
      if (operation === 'list_conversations') {
        return {
          conversation_ids: [conversationId],
          active_conversation_id: null,
        };
      }
      if (operation === 'set_active_conversation') {
        return { active_conversation_id: conversationId };
      }
      throw new Error('unexpected operation');
    });
    const interactiveEntries: Array<{
      line: string;
      options: CommandOutputOptions | undefined;
    }> = [];
    const interactive = createKonclaveCommands({
      client: stubClient(request),
      terminalColumns: () => 100,
      terminalInteractive: () => true,
      output: {
        write: (line, options) => {
          interactiveEntries.push({ line, options });
        },
      },
    })[0];

    await interactive?.handler(commandContext('connect --qr'));

    expect(interactiveEntries.map(({ line }) => line).join('\n')).toContain(
      'QR code: scan the Konclave pairing URI; accessible raw token follows',
    );
    expect(interactiveEntries.some(({ line }) => /[▀▄█]/u.test(line))).toBe(true);
    expect(
      interactiveEntries
        .filter(({ line }) => /[▀▄█]/u.test(line))
        .every(({ options }) => options?.ephemeral === true),
    ).toBe(true);
    expect(interactiveEntries).toContainEqual({
      line: pairingToken,
      options: { ephemeral: true },
    });
    expect(interactiveEntries.map(({ line }) => line).join('\n')).not.toContain(
      `konclave://pair/${pairingToken}`,
    );

    const fallbackEntries: Array<{
      line: string;
      options: CommandOutputOptions | undefined;
    }> = [];
    const fallback = createKonclaveCommands({
      client: stubClient(request),
      terminalColumns: () => 100,
      terminalInteractive: () => false,
      output: {
        write: (line, options) => {
          fallbackEntries.push({ line, options });
        },
      },
    })[0];

    await fallback?.handler(commandContext('connect --qr'));

    expect(fallbackEntries.map(({ line }) => line).join('\n')).toContain(
      'QR unavailable for this terminal; use the raw token below',
    );
    expect(fallbackEntries.some(({ line }) => /[▀▄█]/u.test(line))).toBe(false);
    expect(fallbackEntries).toContainEqual({
      line: pairingToken,
      options: { ephemeral: true },
    });

    const narrowEntries: string[] = [];
    const narrow = createKonclaveCommands({
      client: stubClient(request),
      terminalColumns: () => 20,
      terminalInteractive: () => true,
      output: {
        write: (line) => {
          narrowEntries.push(line);
        },
      },
    })[0];

    await narrow?.handler(commandContext('connect --qr'));

    expect(narrowEntries.join('\n')).toContain(
      'QR unavailable for this terminal; use the raw token below',
    );
    expect(narrowEntries.some((line) => /[▀▄█]/u.test(line))).toBe(false);
  });

  it('resumes an interrupted joiner-side AccountTrusted connection', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'get_pairing_status':
          return pairingStatus({
            phase: 'joiner_awaiting_inviter_authorization',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
          });
        case 'authorize_pairing_inviter':
          return pairingStatus({
            phase: 'joiner_awaiting_welcome',
            inviter_device_id: inviterDeviceId,
            conversation_id: conversationId,
            granted_role: 'member',
            completion_deadline_unix_seconds: 1_787_806_000,
          });
        case 'sync_pairing':
          return {
            pairing: pairingStatus({
              phase: 'completed',
              inviter_device_id: inviterDeviceId,
              conversation_id: conversationId,
              granted_role: 'member',
              completion_deadline_unix_seconds: 1_787_806_000,
            }),
            processed_records: 1,
          };
        case 'list_conversations':
          return {
            conversation_ids: [conversationId],
            active_conversation_id: null,
          };
        case 'set_active_conversation':
          return { active_conversation_id: conversationId };
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`connect resume ${pairingId}`));

    expect(request).toHaveBeenCalledWith('get_pairing_status', { pairing_id: pairingId });
    expect(request).toHaveBeenCalledWith(
      'authorize_pairing_inviter',
      {
        pairing_id: pairingId,
        inviter_device_id: inviterDeviceId,
        conversation_id: conversationId,
        granted_role: 'member',
      },
      {
        deadlineMs: expect.any(Number),
      },
    );
    expect(request).not.toHaveBeenCalledWith('create_pairing_rendezvous', expect.anything());
    expect(request).not.toHaveBeenCalledWith('redeem_pairing_rendezvous', expect.anything());
    expect(request).not.toHaveBeenCalledWith('create_conversation', expect.anything());
    expect(lines).toContain(`pairing ${pairingId} (same-account trust): resuming`);
    expect(lines).toContain(`connected: ${conversationId}`);
  });

  it('does not report connected before the completed conversation exists locally', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'service.status':
          return serviceStatus();
        case 'create_pairing_rendezvous':
          return {
            pairing: pairingStatus(),
            token: pairingToken,
          };
        case 'sync_pairing':
          return {
            pairing: pairingStatus({
              phase: 'completed',
              inviter_device_id: inviterDeviceId,
              conversation_id: conversationId,
              granted_role: 'member',
              completion_deadline_unix_seconds: 1_787_806_000,
            }),
            processed_records: 1,
          };
        case 'list_conversations':
          return {
            conversation_ids: [],
            active_conversation_id: null,
          };
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('connect'));

    expect(lines.join('\n')).toContain('completed pairing conversation is unavailable locally');
    expect(lines.some((line) => line.startsWith('connected: '))).toBe(false);
  });

  it('refuses connection automation outside AccountTrusted policy', async () => {
    const request = vi.fn().mockResolvedValue(
      serviceStatus({
        authorizationPolicy: 'HarnessAttested',
        authorizationEvidence: ['harness_attested'],
      }),
    );
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('connect'));

    expect(lines.join('\n')).toContain('connect requires the AccountTrusted');
    expect(request).toHaveBeenCalledTimes(1);
    expect(request).not.toHaveBeenCalledWith('create_pairing_rendezvous', expect.anything());
  });

  it('refuses connection setup before side effects when the relay is unavailable', async () => {
    const request = vi.fn().mockResolvedValue(serviceStatus({ relayConfigured: false }));
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('connect'));

    expect(lines.join('\n')).toContain('connect requires a configured relay');
    expect(request).toHaveBeenCalledTimes(1);
    expect(request).not.toHaveBeenCalledWith('create_pairing_rendezvous', expect.anything());
  });

  it('refuses administrator capabilities in the AccountTrusted connection flow', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'redeem_pairing_rendezvous') {
        return pairingStatus({
          local_role: 'inviter',
          phase: 'inviter_awaiting_authorization',
          requested_role: 'administrator',
        });
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`connect ${pairingToken}`));

    expect(lines.join('\n')).toContain('accepts only member pairing requests');
    expect(request).not.toHaveBeenCalledWith('create_conversation', expect.anything());
    expect(request).not.toHaveBeenCalledWith('authorize_pairing_joiner', expect.anything());
  });

  it('stops AccountTrusted connection progress on cancellation and deadline', async () => {
    const cancelledRequest = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'create_pairing_rendezvous') {
        return {
          pairing: pairingStatus(),
          token: pairingToken,
        };
      }
      if (operation === 'sync_pairing') {
        return {
          pairing: pairingStatus({ phase: 'cancelled' }),
          processed_records: 1,
        };
      }
      throw new Error('unexpected operation');
    });
    const cancelledLines: string[] = [];
    const cancelledCommand = createKonclaveCommands({
      client: stubClient(cancelledRequest),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          cancelledLines.push(line);
        },
      },
    })[0];
    await cancelledCommand?.handler(commandContext('connect'));

    const expiredRequest = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'create_pairing_rendezvous') {
        return {
          pairing: pairingStatus({ authorization_deadline_unix_seconds: 1_787_805_000 }),
          token: pairingToken,
        };
      }
      if (operation === 'cancel_pairing') {
        return pairingStatus({
          phase: 'cancelled',
          authorization_deadline_unix_seconds: 1_787_805_000,
        });
      }
      throw new Error('unexpected operation');
    });
    const expiredLines: string[] = [];
    const expiredCommand = createKonclaveCommands({
      client: stubClient(expiredRequest),
      nowUnixMilliseconds: () => 1_787_805_000_000,
      sleep: vi.fn().mockResolvedValue(undefined),
      output: {
        write: (line) => {
          expiredLines.push(line);
        },
      },
    })[0];
    await expiredCommand?.handler(commandContext('connect'));

    expect(cancelledLines.join('\n')).toContain('pairing was cancelled');
    expect(expiredLines.join('\n')).toContain('connect timed out');
    expect(expiredLines.join('\n')).toContain('next: run /konclave connect');
    expect(expiredRequest).toHaveBeenCalledWith(
      'cancel_pairing',
      { pairing_id: pairingId },
      { deadlineMs: 30_000 },
    );
    expect(expiredRequest).not.toHaveBeenCalledWith('sync_pairing', expect.anything());
  });

  it('bounds stalled and malformed AccountTrusted connection state', async () => {
    let now = 1_787_805_000_000;
    const sleep = vi.fn(async (milliseconds: number) => {
      now += milliseconds;
    });
    const stalledRequest = vi.fn(async (operation: string) => {
      if (operation === 'service.status') {
        return serviceStatus();
      }
      if (operation === 'create_pairing_rendezvous') {
        return {
          pairing: pairingStatus({ authorization_deadline_unix_seconds: 1_787_805_002 }),
          token: pairingToken,
        };
      }
      if (operation === 'sync_pairing') {
        return {
          pairing: pairingStatus({ authorization_deadline_unix_seconds: 1_787_805_002 }),
          processed_records: 1,
        };
      }
      if (operation === 'cancel_pairing') {
        return pairingStatus({
          phase: 'cancelled',
          authorization_deadline_unix_seconds: 1_787_805_002,
        });
      }
      throw new Error('unexpected operation');
    });
    const stalledLines: string[] = [];
    const stalledCommand = createKonclaveCommands({
      client: stubClient(stalledRequest),
      nowUnixMilliseconds: () => now,
      sleep,
      output: {
        write: (line) => {
          stalledLines.push(line);
        },
      },
    })[0];
    await stalledCommand?.handler(commandContext('connect'));

    const malformedLines: string[] = [];
    const malformedCommand = createKonclaveCommands({
      client: stubClient(
        vi.fn().mockResolvedValue(
          serviceStatus({
            authorizationPolicy: 'AccountTrusted',
            authorizationEvidence: ['account_trusted'],
          }),
        ),
      ),
      output: {
        write: (line) => {
          malformedLines.push(line);
        },
      },
    })[0];
    await malformedCommand?.handler(commandContext('connect pairing_capability-1'));

    expect(stalledLines.join('\n')).toContain('connect timed out');
    expect(stalledLines.join('\n')).toContain('next: run /konclave connect');
    expect(
      stalledRequest.mock.calls.filter(([operation]) => operation === 'sync_pairing'),
    ).toHaveLength(4);
    expect(malformedLines.join('\n')).toContain('use /konclave join');
  });

  it('redeems, creates, and approves an inviter-side pairing explicitly', async () => {
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'redeem_pairing_capability':
        case 'get_pairing_status':
          return pairingStatus({
            local_role: 'inviter',
            phase: 'inviter_awaiting_authorization',
            requested_role: 'administrator',
          });
        case 'create_conversation':
          return { conversation_id: conversationId, routing_id: '55'.repeat(32), epoch: 0 };
        case 'authorize_pairing_joiner':
          return pairingStatus({
            local_role: 'inviter',
            phase: 'inviter_awaiting_join_proof',
            conversation_id: conversationId,
            granted_role: 'member',
            inviter_device_id: inviterDeviceId,
          });
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('join pairing_capability-1'));
    await command?.handler(commandContext('new'));
    await command?.handler(commandContext(`approve ${pairingId} ${conversationId}`));

    expect(request).toHaveBeenCalledWith('redeem_pairing_capability', {
      capability: 'pairing_capability-1',
    });
    expect(request).toHaveBeenCalledWith('create_conversation', {});
    expect(request).toHaveBeenCalledWith('authorize_pairing_joiner', {
      pairing_id: pairingId,
      conversation_id: conversationId,
      granted_role: 'member',
    });
    expect(lines.join('\n')).toContain(`joiner device: ${joinerDeviceId}`);
    expect(lines.join('\n')).toContain(`conversation: ${conversationId}`);
    expect(lines.join('\n')).toContain('phase: inviter_awaiting_join_proof');
  });

  it('creates and selects an explicitly directional request-service channel without activating policy', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'create_request_service_channel') {
        return { conversation_id: conversationId, routing_id: '55'.repeat(32), epoch: 0 };
      }
      if (operation === 'set_active_conversation') {
        return { active_conversation_id: conversationId };
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext(`service create ${joinerDeviceId}`));
    expect(request.mock.calls).toEqual([
      ['create_request_service_channel', { requester_device_id: joinerDeviceId }],
      ['set_active_conversation', { conversation_id: conversationId }],
    ]);
    expect(lines.join('\n')).toContain('Enrollment grants no work authority');
    expect(lines.join('\n')).toContain(joinerDeviceId);
  });

  it('renders authenticated service endpoints and pending requests as untrusted inspection', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'list_request_service_channels') {
        return {
          channels: [
            {
              conversation_id: conversationId,
              operator_device_id: inviterDeviceId,
              requester_device_id: joinerDeviceId,
              requester_enrolled: true,
            },
          ],
        };
      }
      if (operation === 'read_request_service_inbox') {
        return {
          messages: [
            {
              ...historyMessage(1),
              sender_device_id: joinerDeviceId,
              content_type: 'directed_request',
              target_device_id: inviterDeviceId,
              text: 'inspect this request',
            },
          ],
          has_more: false,
        };
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext('service channels'));
    await command?.handler(commandContext(`service inbox ${conversationId}`));
    expect(lines.join('\n')).toContain(`operator: ${inviterDeviceId}`);
    expect(lines.join('\n')).toContain(`requester: ${joinerDeviceId}; enrolled: yes`);
    expect(lines.join('\n')).toContain('inspect this request');
    expect(lines.join('\n')).toContain('untrusted');
    expect(request.mock.calls.map(([operation]) => operation)).toEqual([
      'list_request_service_channels',
      'read_request_service_inbox',
    ]);
  });

  it.each(['text', 'outbound', 'over-limit'])(
    'refuses malformed service inbox pages without ordinary-history fallback: %s',
    async (kind) => {
      const message = {
        ...historyMessage(1),
        content_type: kind === 'text' ? 'text' : 'directed_request',
        direction: kind === 'outbound' ? 'outbound' : 'inbound',
        target_device_id: inviterDeviceId,
      };
      const request = vi.fn(async () => ({
        messages: kind === 'over-limit' ? Array.from({ length: 11 }, () => message) : [message],
        has_more: false,
      }));
      const lines: string[] = [];
      const command = createKonclaveCommands({
        client: stubClient(request),
        output: {
          write: (line) => {
            lines.push(line);
          },
        },
      })[0];
      await command?.handler(commandContext(`service inbox ${conversationId}`));
      expect(lines.join('\n')).toContain('inbox page is malformed');
      expect(request).not.toHaveBeenCalledWith('read_messages', expect.anything());
    },
  );

  it('preserves continuation through empty bounded service-channel and inbox scans without granting work', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'list_request_service_channels') {
        return { channels: [], next_after_conversation_id: conversationId };
      }
      if (operation === 'list_conversations') {
        return { conversation_ids: [conversationId], active_conversation_id: conversationId };
      }
      if (operation === 'read_request_service_inbox') {
        return { messages: [], has_more: true, next_cursor: 17 };
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext('service channels'));
    await command?.handler(commandContext(`service inbox ${conversationId}`));
    expect(request).toHaveBeenCalledWith('read_request_service_inbox', {
      conversation_id: conversationId,
      after_cursor: 0,
      order: 'asc',
      limit: 10,
    });
    expect(lines.join('\n')).toContain(`/konclave service channels ${conversationId}`);
    expect(lines.join('\n')).toContain(`/konclave service inbox ${conversationId} 17`);
    expect(lines.join('\n')).toContain('Inspection grants no work authority');
    expect(
      request.mock.calls.every(([operation]) =>
        [
          'list_request_service_channels',
          'list_conversations',
          'read_request_service_inbox',
        ].includes(operation),
      ),
    ).toBe(true);
  });

  it('surfaces native requester-side inbox refusal instead of falling back to ordinary history', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'list_conversations') {
        return { conversation_ids: [conversationId], active_conversation_id: conversationId };
      }
      throw new LocalServiceError(operation, 'not_authorized');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext(`service inbox ${conversationId}`));
    expect(request).toHaveBeenCalledWith('read_request_service_inbox', {
      conversation_id: conversationId,
      after_cursor: 0,
      order: 'asc',
      limit: 10,
    });
    expect(request).not.toHaveBeenCalledWith('read_messages', expect.anything());
    expect(lines.join('\n')).toContain('not_authorized');
  });

  it.each([
    'service create',
    'service create not-a-device',
    `service create ${joinerDeviceId} extra`,
    `service unknown ${joinerDeviceId}`,
  ])('rejects malformed request-service creation before native dispatch: %s', async (input) => {
    const request = vi.fn();
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext(input));
    expect(request).not.toHaveBeenCalled();
    expect(lines.join('\n')).toContain('konclave:');
  });

  it('approves a joiner-side pairing and exposes bounded progress controls', async () => {
    const awaitingInviter = pairingStatus({
      phase: 'joiner_awaiting_inviter_authorization',
      inviter_device_id: inviterDeviceId,
      conversation_id: conversationId,
      granted_role: 'member',
    });
    const request = vi.fn(async (operation: string) => {
      switch (operation) {
        case 'get_pairing_status':
          return awaitingInviter;
        case 'authorize_pairing_inviter':
          return pairingStatus({
            ...awaitingInviter,
            phase: 'joiner_awaiting_welcome',
          });
        case 'sync_pairing':
          return {
            pairing: pairingStatus({
              ...awaitingInviter,
              phase: 'completed',
            }),
            processed_records: 2,
          };
        case 'cancel_pairing':
          return pairingStatus({
            ...awaitingInviter,
            phase: 'cancelled',
          });
        default:
          throw new Error('unexpected operation');
      }
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(`pairing ${pairingId}`));
    await command?.handler(
      commandContext(`approve ${pairingId} ${'55'.repeat(32)} ${conversationId} member`),
    );
    await command?.handler(
      commandContext(`approve ${pairingId} ${inviterDeviceId} ${'99'.repeat(32)} member`),
    );
    await command?.handler(
      commandContext(`approve ${pairingId} ${inviterDeviceId} ${conversationId} administrator`),
    );
    await command?.handler(
      commandContext(`approve ${pairingId} ${inviterDeviceId} ${conversationId} member`),
    );
    await command?.handler(commandContext(`sync ${pairingId}`));
    await command?.handler(commandContext(`cancel ${pairingId}`));

    expect(request).toHaveBeenCalledWith('authorize_pairing_inviter', {
      pairing_id: pairingId,
      inviter_device_id: inviterDeviceId,
      conversation_id: conversationId,
      granted_role: 'member',
    });
    expect(
      request.mock.calls.filter(([operation]) => operation === 'authorize_pairing_inviter'),
    ).toHaveLength(1);
    expect(lines.join('\n')).toContain(
      'approval values do not match the authenticated pairing state',
    );
    expect(lines.join('\n')).toContain('processed pairing records: 2');
    expect(lines.join('\n')).toContain('phase: completed');
    expect(lines.join('\n')).toContain('phase: cancelled');
  });

  it.each(['member', 'administrator'] as const)(
    'approves an inviter-side %s grant using selected, restored, or explicit conversations',
    async (role) => {
      for (const selection of ['use', 'restored', 'explicit']) {
        const { client, request } = conversationSelectionClient();
        const lines: string[] = [];
        const command = createKonclaveCommands({
          client,
          output: {
            write: (line) => {
              lines.push(line);
            },
          },
        })[0];
        if (selection === 'use') {
          await command?.handler(commandContext(`use ${conversationId}`));
        }
        request.mockClear();
        const targetConversationId = selection === 'explicit' ? '99'.repeat(32) : conversationId;
        await command?.handler(
          commandContext(
            `approve ${pairingId} ${selection === 'explicit' ? `${targetConversationId} ` : ''}${role}`,
          ),
        );
        expect(request).toHaveBeenCalledWith('authorize_pairing_joiner', {
          pairing_id: pairingId,
          conversation_id: targetConversationId,
          granted_role: role,
        });
        expect(
          request.mock.calls.filter(([operation]) => operation === 'authorize_pairing_joiner'),
        ).toHaveLength(1);
        expect(request).not.toHaveBeenCalledWith('set_active_conversation', expect.anything());
        expect(lines.join('\n')).not.toContain('konclave:');
        if (selection === 'explicit') {
          expect(request).not.toHaveBeenCalledWith('list_conversations', {});
        } else {
          expect(request).toHaveBeenCalledWith('list_conversations', {});
        }
      }
    },
  );

  it.each([
    ['administrator', { requested_role: 'member' }, 'cannot be elevated'],
    ['', { phase: 'completed' }, 'cannot be approved in phase'],
    ['owner', {}, 'granted role'],
    [`${'gg'.repeat(32)} member`, {}, 'conversation identifier'],
    [`${conversationId} member extra`, {}, 'usage:'],
    ['', { local_role: 'joiner' }, 'usage:'],
    ['member', { local_role: 'joiner' }, 'usage:'],
    [conversationId, { local_role: 'joiner' }, 'usage:'],
  ] as const)(
    'rejects unsafe or malformed approval arguments %s with pairing state %j',
    async (args, statusOverrides, expectedError) => {
      const { client, request } = conversationSelectionClient(statusOverrides);
      const lines: string[] = [];
      const command = createKonclaveCommands({
        client,
        output: {
          write: (line) => {
            lines.push(line);
          },
        },
      })[0];
      await command?.handler(commandContext(`approve ${pairingId} ${args}`));
      expect(lines.join('\n')).toContain(expectedError);
      expect(
        request.mock.calls.filter(([operation]) => operation.startsWith('authorize_pairing_')),
      ).toHaveLength(0);
      expect(request).not.toHaveBeenCalledWith('set_active_conversation', expect.anything());
    },
  );

  it('sends, replies, and displays synchronized peer text ephemerally', async () => {
    const replyToMessageId = '66'.repeat(16);
    const directedRequestId = '67'.repeat(16);
    const implicitDirectedRequestId = '68'.repeat(16);
    const sentMessageId = '88'.repeat(16);
    const request = vi.fn(async (operation: string, payload: unknown, _options?: unknown) => {
      if (operation === 'send_message') {
        if (typeof payload !== 'object' || payload === null || !('message_id' in payload)) {
          throw new Error('missing message identifier');
        }
        return {
          conversation_id: conversationId,
          message_id: payload.message_id,
          sender_counter: 1,
          cursor: 8,
        };
      }
      if (operation === 'send_directed_request') {
        if (typeof payload !== 'object' || payload === null || !('message_id' in payload)) {
          throw new Error('missing request identifier');
        }
        return {
          conversation_id: conversationId,
          message_id: payload.message_id,
          sender_counter: 2,
          cursor: 9,
        };
      }
      if (operation === 'sync_messages') {
        return { messages: [], has_more: false };
      }
      if (operation === 'list_conversations') {
        return { conversation_ids: [conversationId], active_conversation_id: conversationId };
      }
      if (operation === 'set_active_conversation') {
        if (typeof payload !== 'object' || payload === null || !('conversation_id' in payload)) {
          throw new Error('missing conversation selection');
        }
        return { active_conversation_id: payload.conversation_id };
      }
      if (operation === 'read_messages') {
        return {
          messages: [
            {
              conversation_id: conversationId,
              message_id: replyToMessageId,
              envelope_id: '77'.repeat(16),
              sender_device_id: inviterDeviceId,
              epoch: 1,
              sender_counter: 2,
              sent_at_unix_milliseconds: 1,
              reply_to_message_id: null,
              cursor: 8,
              direction: 'inbound',
              text: 'peer line one\npeer \u202Eline two',
              duplicate: false,
            },
            {
              conversation_id: conversationId,
              message_id: '89'.repeat(16),
              envelope_id: '90'.repeat(16),
              sender_device_id: inviterDeviceId,
              epoch: 1,
              sender_counter: 3,
              sent_at_unix_milliseconds: 2,
              reply_to_message_id: null,
              cursor: 9,
              direction: 'inbound',
              content_type: 'directed_request',
              target_device_id: '91'.repeat(32),
              text: 'confirm the response contract',
              duplicate: false,
            },
          ],
          has_more: true,
          next_cursor: 9,
        };
      }
      throw new Error('unexpected operation');
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(
      commandContext(`send ${conversationId} ${sentMessageId} -- hello -- contract`),
    );
    await command?.handler(
      commandContext(`reply ${conversationId} ${replyToMessageId} -- acknowledged`),
    );
    await command?.handler(
      commandContext(
        `request ${conversationId} ${inviterDeviceId} ${directedRequestId} -- confirm contract`,
      ),
    );
    await command?.handler(
      commandContext(
        `request ${conversationId} ${implicitDirectedRequestId} -- resolve the only peer`,
      ),
    );
    await command?.handler(commandContext('send -- implicit hello'));
    await command?.handler(commandContext(`messages ${conversationId} 7 --order asc`));

    const sends = request.mock.calls.filter(([operation]) => operation === 'send_message');
    expect(sends).toHaveLength(3);
    expect(sends[0]?.[1]).toMatchObject({
      conversation_id: conversationId,
      message_id: sentMessageId,
      text: 'hello -- contract',
    });
    expect(sends[1]?.[1]).toMatchObject({
      conversation_id: conversationId,
      reply_to_message_id: replyToMessageId,
      text: 'acknowledged',
    });
    expect(sends[2]?.[1]).toMatchObject({
      conversation_id: conversationId,
      text: 'implicit hello',
    });
    expect(request).toHaveBeenCalledWith(
      'send_directed_request',
      {
        conversation_id: conversationId,
        message_id: directedRequestId,
        target_device_id: inviterDeviceId,
        text: 'confirm contract',
      },
      { requestId: expect.any(Buffer) },
    );
    expect(request).toHaveBeenCalledWith(
      'send_directed_request',
      {
        conversation_id: conversationId,
        message_id: implicitDirectedRequestId,
        text: 'resolve the only peer',
      },
      { requestId: expect.any(Buffer) },
    );
    expect(
      request.mock.calls.filter(([operation]) => operation === 'set_active_conversation'),
    ).toHaveLength(4);
    expect(
      sends.every(
        ([, payload]) =>
          typeof payload === 'object' &&
          payload !== null &&
          'message_id' in payload &&
          typeof payload.message_id === 'string' &&
          /^[0-9a-f]{32}$/u.test(payload.message_id),
      ),
    ).toBe(true);
    const requestOptions = sends[0]?.[2];
    expect(requestOptions).toEqual({ requestId: expect.any(Buffer) });
    if (
      typeof requestOptions !== 'object' ||
      requestOptions === null ||
      !('requestId' in requestOptions) ||
      !Buffer.isBuffer(requestOptions.requestId)
    ) {
      throw new Error('command did not provide a binary request identifier');
    }
    expect(requestOptions.requestId).toHaveLength(16);
    expect(request).toHaveBeenCalledWith('read_messages', {
      conversation_id: conversationId,
      after_cursor: 7,
      order: 'asc',
      limit: 10,
    });
    expect(
      entries.some(
        (entry) =>
          entry.line ===
            '1970-01-01T00:00:00.001Z untrusted peer text: "peer line one\\npeer �line two"' &&
          entry.options?.ephemeral === true,
      ),
    ).toBe(true);
    expect(
      entries.some(
        (entry) =>
          entry.line ===
            `1970-01-01T00:00:00.002Z untrusted peer directed request to ${'91'.repeat(32)}: "confirm the response contract"` &&
          entry.options?.ephemeral === true,
      ),
    ).toBe(true);
    expect(
      entries.some(
        (entry) => entry.line === `next: /konclave messages ${conversationId} 9 --order asc`,
      ),
    ).toBe(true);
    expect(entries.some((entry) => entry.line.includes('more history remains to scan'))).toBe(true);
  });

  it.each(['admitted', 'expired_before_admission', 'ended_without_response'])(
    'renders %s receipts as untrusted ephemeral delivery metadata only',
    async (outcome) => {
      const { command, entries } = historyCommandFixture(() => ({
        messages: [
          {
            ...historyMessage(1),
            content_type: 'request_delivery_outcome',
            reply_to_message_id: '66'.repeat(16),
            outcome,
            text: 'This peer text must not be rendered.',
          },
        ],
        has_more: false,
      }));
      await command.handler(commandContext('messages'));
      const metadata = entries.filter((entry) => entry.line.includes('request delivery metadata'));
      expect(metadata).toHaveLength(1);
      expect(metadata[0]?.line).toContain(
        `untrusted peer request delivery metadata: request ${'66'.repeat(16)}, reported ${outcome}; not a response or instruction`,
      );
      expect(metadata[0]?.options?.ephemeral).toBe(true);
      expect(entries.some((entry) => entry.line.includes('This peer text'))).toBe(false);
    },
  );

  it.each([
    { outcome: 'responded', reply_to_message_id: '66'.repeat(16) },
    { outcome: 'unknown', reply_to_message_id: '66'.repeat(16) },
    { outcome: 1, reply_to_message_id: '66'.repeat(16) },
    { outcome: 'admitted', reply_to_message_id: null },
    { outcome: 'admitted', reply_to_message_id: 'bad' },
  ])('rejects malformed receipt history %j', async (receipt) => {
    const { command, entries } = historyCommandFixture(() => ({
      messages: [{ ...historyMessage(1), content_type: 'request_delivery_outcome', ...receipt }],
      has_more: false,
    }));
    await command.handler(commandContext('messages'));
    expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(true);
    expect(entries.some((entry) => entry.line.includes('request delivery metadata'))).toBe(false);
  });

  it.each(['normal', 'verbose'] as const)(
    'requests newest-first history and reports UTC or an explicit timestamp diagnostic in %s mode',
    async (mode) => {
      const { command, request, entries } = historyCommandFixture(
        () => ({
          messages: [
            historyMessage(12),
            historyMessage(11, Number.MAX_SAFE_INTEGER + 1),
            historyMessage(10, 8_640_000_000_000_001),
            historyMessage(9, 8_640_000_000_000_000),
          ],
          has_more: false,
        }),
        mode,
      );
      await command.handler(commandContext('messages'));
      expect(request).toHaveBeenCalledWith('read_messages', {
        conversation_id: conversationId,
        after_cursor: 0,
        order: 'desc',
        limit: 10,
      });
      const bodies = entries.filter((entry) => entry.line.includes('untrusted peer text:'));
      expect(bodies.map((entry) => entry.line)).toEqual([
        '2026-10-01T00:00:00.000Z untrusted peer text: "history-12"',
        '[timestamp unavailable: sender value is outside the supported UTC range] untrusted peer text: "history-11"',
        '[timestamp unavailable: sender value is outside the supported UTC range] untrusted peer text: "history-10"',
        '+275760-09-13T00:00:00.000Z untrusted peer text: "history-9"',
      ]);
      expect(bodies.every((entry) => entry.options?.ephemeral === true)).toBe(true);
      expect(entries.some((entry) => entry.line.startsWith('next:'))).toBe(false);
    },
  );

  it.each([-1, 1.5, '1', undefined, null])(
    'rejects malformed sender timestamp %s rather than inventing a date',
    async (timestamp) => {
      const { command, entries } = historyCommandFixture(() => ({
        messages: [{ ...historyMessage(1), sent_at_unix_milliseconds: timestamp }],
        has_more: false,
      }));
      await command.handler(commandContext('messages'));
      expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(true);
      expect(entries.some((entry) => entry.line.includes('untrusted peer text:'))).toBe(false);
    },
  );

  it.each([
    ['--since 2026-10-01T01:00:00+01:00', { since_unix_milliseconds: Date.UTC(2026, 9, 1) }],
    ['--until 2026-10-01T18:30:00-05:30', { until_unix_milliseconds: Date.UTC(2026, 9, 2) }],
    ['--since 2024-02-29T00:00:00Z', { since_unix_milliseconds: Date.UTC(2024, 1, 29) }],
    [
      '--since 0099-01-01T00:00:00Z',
      { since_unix_milliseconds: Date.parse('0099-01-01T00:00:00Z') },
    ],
    ['--since 1970-01-01T00:00:00.123456Z', { since_unix_milliseconds: 124 }],
    ['--until 1970-01-01T00:00:00.0001Z', { until_unix_milliseconds: 1 }],
    ['--since 1969-12-31T23:59:59.9999Z', { since_unix_milliseconds: 0 }],
    ['--until 1969-12-31T23:59:59Z', { until_unix_milliseconds: -1000 }],
    [
      '--since 1970-01-01t00:00:00z --until 1970-01-01T01:00:00+01:00',
      { since_unix_milliseconds: 0, until_unix_milliseconds: 0 },
    ],
  ] as const)('normalizes exact RFC 3339 filter bounds: %s', async (args, expected) => {
    const { command, request, entries } = historyCommandFixture(() => ({
      messages: [],
      has_more: false,
    }));
    await command.handler(commandContext(`messages ${conversationId} ${args}`));
    expect(request).toHaveBeenCalledWith('read_messages', {
      conversation_id: conversationId,
      after_cursor: 0,
      order: 'desc',
      limit: 10,
      ...expected,
    });
    expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(false);
  });

  it.each([
    '--order newest',
    '--order',
    '--order asc --order desc',
    '--before-cursor',
    '--before-cursor 0',
    '--before-cursor -1',
    '--before-cursor 9007199254740992',
    '20 --before-cursor 20',
    '--since 2026-10-01',
    '--since 2026-10-01T00:00:00',
    '--since 2026-02-30T00:00:00Z',
    '--since 2025-02-29T00:00:00Z',
    '--since 2026-13-01T00:00:00Z',
    '--since 2026-10-01T24:00:00Z',
    '--since 2026-10-01T00:00:60Z',
    '--since 2026-10-01T00:00:00+24:00',
    '--since 0000-01-01T00:00:00+00:01',
    '--until 9999-12-31T23:59:59.9999Z',
    '--until 2026-10-01T00:00:00+00:60',
    '--since 2026-10-02T00:00:00Z --until 2026-10-01T00:00:00Z',
    '--since 1970-01-01T00:00:00.0002Z --until 1970-01-01T00:00:00.0001Z',
    '--since 2026-10-01T00:00:00Z --since 2026-10-01T00:00:00Z',
    '--until --order asc',
    '--after 1',
    '--order=asc',
    `--since ${'1'.repeat(129)}`,
  ])('rejects unsafe history arguments before synchronization: %s', async (args) => {
    const { command, request, entries } = historyCommandFixture(() => ({
      messages: [],
      has_more: false,
    }));
    await command.handler(commandContext(`messages ${conversationId} ${args}`));
    expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(true);
    expect(request).not.toHaveBeenCalledWith('sync_messages', expect.anything());
    expect(request).not.toHaveBeenCalledWith('read_messages', expect.anything());
  });

  it.each(['asc', 'desc'] as const)(
    'resumes an empty filtered %s scan using the scanned cursor and preserves every bound',
    async (order) => {
      const getPage = vi
        .fn<() => unknown>()
        .mockReturnValueOnce({ messages: [], has_more: true, next_cursor: 100 })
        .mockReturnValueOnce({
          messages: [historyMessage(order === 'asc' ? 101 : 99)],
          has_more: false,
        });
      const { command, request, entries } = historyCommandFixture(getPage);
      await command.handler(
        commandContext(
          `messages ${conversationId} 7 --order ${order} --before-cursor 200 --since 2026-10-01T01:00:00+01:00 --until 2026-11-01T02:00:00+02:00`,
        ),
      );
      expect(
        entries.some((entry) => entry.line.includes('none matched in this bounded scan')),
      ).toBe(true);
      const continuation = entries.find((entry) => entry.line.startsWith('next: /konclave '));
      const expectedAfter = order === 'asc' ? 100 : 7;
      const expectedBefore = order === 'asc' ? 200 : 100;
      expect(continuation?.line).toBe(
        `next: /konclave messages ${conversationId} ${expectedAfter} --order ${order} --before-cursor ${expectedBefore} --since 2026-10-01T00:00:00.000Z --until 2026-11-01T00:00:00.000Z`,
      );
      if (!continuation) {
        throw new Error('history continuation is missing');
      }
      await command.handler(commandContext(continuation.line.slice('next: /konclave '.length)));
      const reads = request.mock.calls
        .filter(([operation]) => operation === 'read_messages')
        .map(([, payload]) => payload);
      expect(reads).toEqual([
        {
          conversation_id: conversationId,
          after_cursor: 7,
          before_cursor: 200,
          order,
          since_unix_milliseconds: Date.UTC(2026, 9, 1),
          until_unix_milliseconds: Date.UTC(2026, 10, 1),
          limit: 10,
        },
        {
          conversation_id: conversationId,
          after_cursor: expectedAfter,
          before_cursor: expectedBefore,
          order,
          since_unix_milliseconds: Date.UTC(2026, 9, 1),
          until_unix_milliseconds: Date.UTC(2026, 10, 1),
          limit: 10,
        },
      ]);
      expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(false);
    },
  );

  it.each([undefined, 0, 200, 250, '100'])(
    'rejects unusable history continuation %s instead of guessing from matching messages',
    async (cursor) => {
      const { command, entries } = historyCommandFixture(() => ({
        messages: [],
        has_more: true,
        next_cursor: cursor,
      }));
      await command.handler(commandContext(`messages ${conversationId} --before-cursor 200`));
      expect(entries.some((entry) => entry.line.startsWith('konclave:'))).toBe(true);
      expect(entries.some((entry) => entry.line.startsWith('next:'))).toBe(false);
    },
  );

  it('displays typed policy history without treating receipt as authority', async () => {
    const proposalId = '31'.repeat(16);
    const policyDigest = '32'.repeat(32);
    const replacementDigest = '33'.repeat(32);
    const baseMessage = {
      conversation_id: conversationId,
      envelope_id: '34'.repeat(16),
      sender_device_id: inviterDeviceId,
      epoch: 1,
      sender_counter: 2,
      sent_at_unix_milliseconds: 1,
      reply_to_message_id: null,
      duplicate: false,
    };
    const request = vi.fn(async (operation: string) => {
      if (operation === 'sync_messages') {
        return { messages: [], has_more: false };
      }
      if (operation === 'read_messages') {
        return {
          messages: [
            {
              ...baseMessage,
              message_id: '35'.repeat(16),
              cursor: 1,
              direction: 'inbound',
              content_type: 'collaboration_policy_proposal',
              proposal_id: proposalId,
              policy_digest: policyDigest,
              replaces_policy_digest: null,
            },
            {
              ...baseMessage,
              message_id: '36'.repeat(16),
              cursor: 2,
              direction: 'inbound',
              content_type: 'collaboration_policy_proposal',
              proposal_id: proposalId,
              policy_digest: policyDigest,
              replaces_policy_digest: replacementDigest,
            },
            {
              ...baseMessage,
              message_id: '37'.repeat(16),
              cursor: 3,
              direction: 'outbound',
              content_type: 'collaboration_policy_response',
              proposal_id: proposalId,
              policy_digest: policyDigest,
              outcome: 'accepted',
            },
            {
              ...baseMessage,
              message_id: '38'.repeat(16),
              cursor: 4,
              direction: 'inbound',
              content_type: 'collaboration_policy_revocation',
              policy_digest: policyDigest,
            },
          ],
          has_more: false,
        };
      }
      throw new Error('unexpected operation');
    });
    const entries: Array<{ line: string; options: CommandOutputOptions | undefined }> = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line, options) => {
          entries.push({ line, options });
        },
      },
    })[0];

    await command?.handler(commandContext(`messages ${conversationId} --order asc`));

    const output = entries.map((entry) => entry.line).join('\n');
    expect(output).toContain('receipt does not activate local authority');
    expect(output).toContain(`replacing ${replacementDigest}`);
    expect(output).toContain('local policy response');
    expect(output).toContain('reported accepted');
    expect(output).toContain('untrusted peer policy revocation');
    expect(
      entries
        .filter((entry) => entry.line.includes('policy '))
        .every((entry) => entry.options?.ephemeral === true),
    ).toBe(true);
  });

  it.each(selectedConversationCases)(
    'honors selected, restored, and explicit conversations for %s',
    async (args, expectedOperation, expectedPayload) => {
      for (const selection of ['use', 'restored', 'explicit']) {
        const otherConversationId = '99'.repeat(32);
        const lines: string[] = [];
        const { client, request } = conversationSelectionClient();
        const command = createKonclaveCommands({
          client,
          output: {
            write: (line) => {
              lines.push(line);
            },
          },
        })[0];
        if (selection !== 'restored') {
          await command?.handler(commandContext(`use ${conversationId}`));
        }
        await command?.handler(
          commandContext(
            selection === 'explicit' ? args.replace(/^(\w+)/u, `$1 ${otherConversationId}`) : args,
          ),
        );
        const calls = request.mock.calls.filter(([operation]) => operation === expectedOperation);
        expect(calls).toHaveLength(1);
        expect(calls[0]?.[1]).toMatchObject({
          conversation_id: selection === 'explicit' ? otherConversationId : conversationId,
          ...expectedPayload,
        });
        expect(lines.join('\n')).not.toContain('konclave:');
        if (selection !== 'explicit') {
          expect(request).toHaveBeenCalledWith('list_conversations', {});
        } else {
          expect(request).not.toHaveBeenCalledWith('list_conversations', {});
        }
      }
    },
  );

  it.each(implicitConversationCases)(
    'uses the agent-selected conversation without recreating the handler for %s',
    async (args, operation, payload) => {
      const { client, request } = conversationSelectionClient();
      const lines: string[] = [];
      const command = createKonclaveCommands({
        client,
        output: {
          write: (line) => {
            lines.push(line);
          },
        },
      })[0];
      const tool = createKonclaveTools({ client }).find(
        (candidate) => candidate.name === 'set_active_conversation',
      );
      if (!command || !tool) {
        throw new Error('conversation selection surfaces are missing');
      }
      await command.handler(commandContext(`use ${conversationId}`));
      const otherConversationId = '99'.repeat(32);
      await tool.handler({ conversation_id: otherConversationId });
      request.mockClear();

      await command.handler(commandContext(args));

      expect(request).toHaveBeenCalledWith('list_conversations', {});
      const operationCalls = request.mock.calls.filter(([name]) => name === operation);
      expect(operationCalls).toHaveLength(1);
      expect(operationCalls[0]?.[1]).toMatchObject({
        conversation_id: otherConversationId,
        ...payload,
      });
      expect(lines.join('\n')).not.toContain('konclave:');
    },
  );

  it.each(implicitConversationCases)(
    'does not reuse an earlier selection after a failed durable read for %s',
    async (args) => {
      for (const failure of ['missing', 'malformed', 'unavailable']) {
        const { client, request } = conversationSelectionClient();
        const lines: string[] = [];
        const command = createKonclaveCommands({
          client,
          output: {
            write: (line) => {
              lines.push(line);
            },
          },
        })[0];
        await command?.handler(commandContext(`use ${conversationId}`));
        request.mockClear();
        const implementation = request.getMockImplementation();
        if (!implementation) {
          throw new Error('selection client implementation is missing');
        }
        request.mockImplementation(async (operation, payload) => {
          if (operation !== 'list_conversations') {
            return implementation(operation, payload);
          }
          if (failure === 'unavailable') {
            throw new Error('selection read unavailable');
          }
          return {
            conversation_ids: [conversationId],
            active_conversation_id: failure === 'missing' ? null : 'malformed',
          };
        });

        await command?.handler(commandContext(args));

        expect(
          request.mock.calls.filter(([operation]) => operation !== 'get_pairing_status'),
        ).toEqual([['list_conversations', {}]]);
        expect(lines.some((line) => line.startsWith('konclave:'))).toBe(true);
      }
    },
  );

  it.each([
    'request --to -- missing',
    'request --to short -- malformed',
    `request --to ${'z'.repeat(64)} -- nonhex`,
    `request --to ${'AB'.repeat(32)} -- uppercase`,
    `request --to ${inviterDeviceId} --to ${joinerDeviceId} -- repeated`,
    `request --to ${inviterDeviceId} --to ${inviterDeviceId} -- duplicated`,
    `request ${conversationId} ${joinerDeviceId} --to ${inviterDeviceId} -- conflicting`,
    `request ${conversationId} ${inviterDeviceId} --to ${inviterDeviceId} -- duplicated target`,
    `request --target ${inviterDeviceId} -- unknown`,
    `request --to=${inviterDeviceId} -- unsupported option`,
    `request ${'77'.repeat(16)} ${'88'.repeat(16)} --to ${inviterDeviceId} -- ambiguous`,
  ])('rejects unsafe named request targets without sending: %s', async (args) => {
    const { client, request } = conversationSelectionClient();
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client,
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(args));

    expect(lines.some((line) => line.startsWith('konclave:'))).toBe(true);
    expect(request.mock.calls.every(([operation]) => operation === 'list_conversations')).toBe(
      true,
    );
  });

  it('preserves explicit request targets and rejects ambiguous identifiers', async () => {
    const request = vi.fn(async (operation: string, payload: unknown) => {
      if (operation === 'list_conversations') {
        return { conversation_ids: [conversationId], active_conversation_id: conversationId };
      }
      if (operation === 'set_active_conversation') {
        return { active_conversation_id: conversationId };
      }
      if (
        operation === 'send_directed_request' &&
        typeof payload === 'object' &&
        payload !== null &&
        'message_id' in payload
      ) {
        return {
          conversation_id: conversationId,
          message_id: payload.message_id,
          sender_counter: 1,
          cursor: 9,
        };
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];
    await command?.handler(commandContext(`use ${conversationId}`));
    for (const args of [
      `request ${'77'.repeat(16)} ${'88'.repeat(16)} -- ambiguous`,
      `request ${conversationId} ${'77'.repeat(16)} ${'88'.repeat(16)} -- ambiguous`,
      `request ${'z'.repeat(64)} -- invalid conversation`,
      `reply ${'z'.repeat(32)} -- invalid reply`,
      'messages -1',
      'messages 9007199254740992',
    ]) {
      await command?.handler(commandContext(args));
    }
    expect(
      request.mock.calls
        .filter(([operation]) => operation !== 'list_conversations')
        .map(([operation]) => operation),
    ).toEqual(['set_active_conversation']);
    expect(lines.filter((line) => line.startsWith('konclave:'))).toHaveLength(6);
    await command?.handler(
      commandContext(`request ${conversationId} ${inviterDeviceId} ${'77'.repeat(16)} -- targeted`),
    );
    expect(request).toHaveBeenCalledWith(
      'send_directed_request',
      {
        conversation_id: conversationId,
        target_device_id: inviterDeviceId,
        message_id: '77'.repeat(16),
        text: 'targeted',
      },
      { requestId: expect.any(Buffer) },
    );
  });

  it('restores the active conversation for implicit sends after restart', async () => {
    const otherConversationId = '99'.repeat(32);
    const request = vi.fn(async (operation: string, payload: unknown) => {
      if (operation === 'list_conversations') {
        return {
          conversation_ids: [otherConversationId],
          active_conversation_id: conversationId,
        };
      }
      if (operation === 'send_message') {
        if (
          typeof payload !== 'object' ||
          payload === null ||
          !('conversation_id' in payload) ||
          !('message_id' in payload)
        ) {
          throw new Error('missing message identity');
        }
        return {
          conversation_id: payload.conversation_id,
          message_id: payload.message_id,
          sender_counter: 1,
          cursor: 9,
        };
      }
      throw new Error('unexpected operation');
    });
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: { write: () => {} },
    })[0];

    await command?.handler(commandContext('send -- resumed hello'));

    expect(request).toHaveBeenCalledWith('list_conversations', {});
    expect(request).toHaveBeenCalledWith(
      'send_message',
      expect.objectContaining({
        conversation_id: conversationId,
        text: 'resumed hello',
      }),
      { requestId: expect.any(Buffer) },
    );
  });

  it.each(selectedConversationCases)(
    'fails closed for %s with malformed selection',
    async (args) => {
      const lines: string[] = [];
      const request = vi.fn().mockResolvedValueOnce({
        conversation_ids: [conversationId],
        active_conversation_id: 'short',
      });
      const command = createKonclaveCommands({
        client: stubClient(request),
        output: {
          write: (line) => {
            lines.push(line);
          },
        },
      })[0];

      await command?.handler(commandContext(args));

      expect(lines.join('\n')).toContain('active conversation identifier');
      expect(request).toHaveBeenCalledExactlyOnceWith('list_conversations', {});
    },
  );

  it.each(selectedConversationCases)('does not guess a conversation for %s', async (args) => {
    const lines: string[] = [];
    const request = vi.fn().mockResolvedValue({
      conversation_ids: [conversationId],
      active_conversation_id: null,
    });
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext(args));

    expect(lines.join('\n')).toContain('no active conversation is selected');
    expect(request).toHaveBeenCalledExactlyOnceWith('list_conversations', {});
  });

  it('rejects unsafe workflow arguments before their side effects', async () => {
    const request = vi.fn(async (operation: string) => {
      if (operation === 'get_pairing_status') {
        return pairingStatus({
          local_role: 'inviter',
          phase: 'inviter_awaiting_authorization',
          requested_role: 'member',
        });
      }
      throw new Error('unexpected operation');
    });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('join capability with spaces'));
    await command?.handler(commandContext(`approve ${pairingId} ${conversationId} administrator`));
    await command?.handler(commandContext(`send ${conversationId} missing-separator`));
    await command?.handler(commandContext(`messages ${conversationId} unsafe-cursor`));

    expect(lines.join('\n')).toContain('valid pairing capability is required');
    expect(lines.join('\n')).toContain('cannot be elevated');
    expect(lines.join('\n')).toContain('usage: /konclave send');
    expect(lines.join('\n')).toContain('after-cursor must be');
    expect(request).not.toHaveBeenCalledWith('authorize_pairing_joiner', expect.anything());
    expect(request).not.toHaveBeenCalledWith('send_message', expect.anything());
    expect(request).not.toHaveBeenCalledWith('sync_messages', expect.anything());
  });

  it('surfaces malformed workflow results as bounded command failures', async () => {
    const pairingLines: string[] = [];
    const pairingCommand = createKonclaveCommands({
      client: stubClient(
        vi.fn().mockResolvedValue({
          pairing: pairingStatus({ phase: 'invented_phase' }),
          capability: 'pairing_capability-1',
        }),
      ),
      output: {
        write: (line) => {
          pairingLines.push(line);
        },
      },
    })[0];
    await pairingCommand?.handler(commandContext('pair member'));

    const sentLines: string[] = [];
    const sentCommand = createKonclaveCommands({
      client: stubClient(
        vi.fn().mockResolvedValue({
          conversation_id: conversationId,
          message_id: '88'.repeat(16),
          cursor: 'not-an-integer',
        }),
      ),
      output: {
        write: (line) => {
          sentLines.push(line);
        },
      },
    })[0];
    await sentCommand?.handler(
      commandContext(`send ${conversationId} ${'88'.repeat(16)} -- hello`),
    );

    const messageLines: string[] = [];
    const messageRequest = vi
      .fn()
      .mockResolvedValueOnce({ messages: [], has_more: false })
      .mockResolvedValueOnce({
        messages: [
          {
            message_id: '99'.repeat(16),
            sender_device_id: 'short',
            sent_at_unix_milliseconds: 1,
            cursor: 1,
            direction: 'inbound',
            text: 'hello',
            duplicate: false,
          },
        ],
        has_more: false,
      });
    const messageCommand = createKonclaveCommands({
      client: stubClient(messageRequest),
      output: {
        write: (line) => {
          messageLines.push(line);
        },
      },
    })[0];
    await messageCommand?.handler(commandContext(`messages ${conversationId}`));

    expect(pairingLines.join('\n')).toContain('pairing phase is malformed');
    expect(sentLines.join('\n')).toContain('sent-message response is malformed');
    expect(messageLines.join('\n')).toContain('sender device identifier');
  });

  it('bounds conversation output and reports malformed command results', async () => {
    const conversations = Array.from({ length: 24 }, (_, index) =>
      index.toString(16).padStart(64, '0'),
    );
    const request = vi
      .fn()
      .mockResolvedValueOnce({ conversation_ids: conversations })
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ conversation_ids: [7] })
      .mockRejectedValueOnce(new LocalServiceError('service.status', 'busy'))
      .mockRejectedValueOnce({ opaque: true });
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(request),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('conversations'));
    expect(lines).toHaveLength(20);
    await command?.handler(commandContext('identity'));
    await command?.handler(commandContext('conversations'));
    await command?.handler(commandContext('status'));
    await command?.handler(commandContext('identity'));

    expect(lines.join('\n')).toContain('identity response is malformed');
    expect(lines.join('\n')).toContain('conversation response is malformed');
    expect(lines.join('\n')).toContain('service.status failed (busy)');
    expect(lines.at(-1)).toBe('konclave: failed');
  });

  it('reports invalid mute identifiers and argument bounds as command output', async () => {
    const lines: string[] = [];
    const command = createKonclaveCommands({
      client: stubClient(),
      output: {
        write: (line) => {
          lines.push(line);
        },
      },
    })[0];

    await command?.handler(commandContext('mute not-an-id'));
    await command?.handler(commandContext('one two three four five'));
    await command?.handler(commandContext(`status ${'x'.repeat(129)}`));
    await command?.handler(commandContext('x'.repeat(16 * 1024 + 1)));

    expect(lines.join('\n')).toContain('conversation identifier is required');
    expect(lines.join('\n')).toContain('unknown subcommand');
    expect(lines.join('\n')).toContain('argument is too long');
    expect(lines.join('\n')).toContain('command is too long');
  });
});

describe('session join configuration', () => {
  it('declares no MCP server and therefore starts no daemon', () => {
    const config = createExtensionJoinConfig(stubClient(), { write: () => {} });

    expect(config.mcpServers).toEqual({});
    expect(Object.keys(config.mcpServers)).toHaveLength(0);
    expect(config.hooks).toEqual({});
    expect(config.tools.map((tool) => tool.name).sort()).toEqual([...toolOperations].sort());
    expect(config.commands.map((command) => command.name)).toEqual(['konclave']);
    // Nothing in the configuration names an executable to launch.
    expect(JSON.stringify(config)).not.toContain('KonclaveLocalDaemon');
  });
});

describe('issuer key material', () => {
  it('never exposes a signing seed through an error or a key object', () => {
    const seed = Buffer.alloc(32, 7);
    const key = privateKeyFromSeed(seed);
    expect(String(key)).not.toContain(seed.toString('hex'));
    expect(() => privateKeyFromSeed(Buffer.alloc(31))).toThrow(
      'an Ed25519 seed must be exactly 32 bytes',
    );
    expect(() => publicKeyFromRaw(Buffer.alloc(31))).toThrow(
      'an Ed25519 public key must be exactly 32 bytes',
    );
    expect(rawPublicKey(key)).toHaveLength(32);
    expect(
      verifyMessage(publicKeyFromRaw(rawPublicKey(key)), Buffer.alloc(1), Buffer.alloc(63)),
    ).toBe(false);
  });

  it('clears the seed immediately after importing the key', () => {
    const seed = Buffer.alloc(32, 9);
    const key = privateKeyFromSeedAndZeroize(seed);
    expect(seed).toEqual(Buffer.alloc(32));
    expect(String(key)).not.toContain('09'.repeat(32));
  });
});

describe('shared-service delivery adaptation', () => {
  it.each(['admitted', 'expired_before_admission', 'ended_without_response'])(
    'rejects %s receipts on the automatic model-turn lane',
    async (outcome) => {
      const request = vi.fn().mockResolvedValue({
        events: [
          {
            notificationId: '01'.repeat(16),
            leaseGeneration: 1,
            sequence: 1,
            conversation: '04'.repeat(32),
            sender: '05'.repeat(32),
            relayCursor: 1,
            payload: {
              kind: 'request_delivery_outcome',
              messageId: '07'.repeat(16),
              replyToMessageId: '08'.repeat(16),
              outcome,
            },
          },
        ],
      });
      const channel = createLocalServiceDeliveryChannel(stubClient(request));
      await expect(
        channel.request({ kind: 'wait-and-claim', maxEvents: 1, waitMilliseconds: 0 }),
      ).rejects.toThrow('delivery response is malformed');
    },
  );

  it('maps the bounded service batch onto the existing coordinator contract', async () => {
    const request = vi.fn().mockResolvedValue({
      events: [
        {
          notificationId: '01'.repeat(16),
          leaseGeneration: 2,
          sequence: 3,
          conversation: '04'.repeat(32),
          sender: '05'.repeat(32),
          relayCursor: 6,
          payload: {
            kind: 'application_text',
            messageId: '07'.repeat(16),
            text: 'hello',
          },
        },
      ],
    });

    const channel = createLocalServiceDeliveryChannel(stubClient(request));

    await expect(
      channel.request({ kind: 'wait-and-claim', maxEvents: 8, waitMilliseconds: 20 }),
    ).resolves.toEqual({
      kind: 'batch',
      events: [
        {
          notificationId: Buffer.alloc(16, 1),
          leaseGeneration: 2,
          sequence: 3,
          conversation: Buffer.alloc(32, 4),
          sender: Buffer.alloc(32, 5),
          relayCursor: 6,
          payload: {
            kind: 'application-text',
            messageId: Buffer.alloc(16, 7),
            text: 'hello',
          },
        },
      ],
    });
    expect(request).toHaveBeenCalledWith(
      'delivery.claim',
      { maxEvents: 8, waitMilliseconds: 20 },
      5_020,
    );
  });

  it('preserves directed-request target and body in the coordinator contract', async () => {
    const request = vi.fn().mockResolvedValue({
      events: [
        {
          notificationId: '01'.repeat(16),
          leaseGeneration: 2,
          sequence: 3,
          conversation: '04'.repeat(32),
          sender: '05'.repeat(32),
          relayCursor: 6,
          payload: {
            kind: 'directed_request',
            messageId: '07'.repeat(16),
            targetDeviceId: '06'.repeat(32),
            text: 'confirm the response contract',
          },
        },
      ],
    });
    const channel = createLocalServiceDeliveryChannel(stubClient(request));

    await expect(
      channel.request({ kind: 'wait-and-claim', maxEvents: 8, waitMilliseconds: 20 }),
    ).resolves.toMatchObject({
      kind: 'batch',
      events: [
        {
          payload: {
            kind: 'directed-request',
            messageId: Buffer.alloc(16, 7),
            target: Buffer.alloc(32, 6),
            text: 'confirm the response contract',
          },
        },
      ],
    });
  });

  it('rejects malformed event identifiers before they reach the coordinator', async () => {
    const request = vi.fn().mockResolvedValue({
      events: [
        {
          notificationId: 'not-hex',
          leaseGeneration: 2,
          sequence: 3,
          conversation: '04'.repeat(32),
          sender: '05'.repeat(32),
          relayCursor: 6,
          payload: {
            kind: 'application_text',
            messageId: '07'.repeat(16),
            text: 'hello',
          },
        },
      ],
    });
    const channel = createLocalServiceDeliveryChannel(stubClient(request));

    await expect(
      channel.request({ kind: 'wait-and-claim', maxEvents: 8, waitMilliseconds: 20 }),
    ).rejects.toThrow('delivery response is malformed');
  });

  it('maps membership payloads and delivery transitions', async () => {
    const events = [
      {
        notificationId: '01'.repeat(16),
        leaseGeneration: 2,
        sequence: 3,
        conversation: '04'.repeat(32),
        sender: '05'.repeat(32),
        relayCursor: 6,
        payload: {
          kind: 'member_added',
          device: '06'.repeat(32),
          role: 'administrator',
        },
      },
      {
        notificationId: '02'.repeat(16),
        leaseGeneration: 2,
        sequence: 4,
        conversation: '04'.repeat(32),
        sender: '05'.repeat(32),
        relayCursor: 7,
        payload: { kind: 'member_removed', device: '07'.repeat(32) },
      },
      {
        notificationId: '03'.repeat(16),
        leaseGeneration: 2,
        sequence: 5,
        conversation: '04'.repeat(32),
        sender: '05'.repeat(32),
        relayCursor: 8,
        payload: {
          kind: 'member_role_changed',
          device: '08'.repeat(32),
          role: 'member',
        },
      },
      {
        notificationId: '04'.repeat(16),
        leaseGeneration: 2,
        sequence: 6,
        conversation: '04'.repeat(32),
        sender: '05'.repeat(32),
        relayCursor: 9,
        payload: { kind: 'local_access_removed', device: '09'.repeat(32) },
      },
    ];
    const request = vi
      .fn()
      .mockResolvedValueOnce({ events })
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce(
        serviceStatus({
          deviceId: '0a'.repeat(32),
          pendingEvents: 3,
          claimedEvents: 4,
        }),
      );
    const client = stubClient(request);
    const channel = createLocalServiceDeliveryChannel(client);
    const claimed = await channel.request({
      kind: 'wait-and-claim',
      maxEvents: 4,
      waitMilliseconds: 0,
    });
    expect(claimed).toMatchObject({
      kind: 'batch',
      events: [
        { payload: { kind: 'member-added', role: 'administrator' } },
        { payload: { kind: 'member-removed' } },
        { payload: { kind: 'member-role-changed', role: 'member' } },
        { payload: { kind: 'local-access-removed' } },
      ],
    });

    await expect(
      channel.request({
        kind: 'acknowledge',
        notificationId: Buffer.alloc(16, 1),
        leaseGeneration: 2,
      }),
    ).resolves.toEqual({ kind: 'accepted' });
    await expect(
      channel.request({
        kind: 'release',
        notificationId: Buffer.alloc(16, 2),
        leaseGeneration: 2,
      }),
    ).resolves.toEqual({ kind: 'accepted' });
    await expect(
      channel.request({
        kind: 'heartbeat',
        turn: {
          conversation: '04'.repeat(32),
          policyDigest: '0b'.repeat(32),
          requestMessageId: '0c'.repeat(16),
          attempt: 2,
        },
      }),
    ).resolves.toEqual({ kind: 'accepted' });
    expect(request).toHaveBeenCalledWith('delivery.heartbeat', {
      turn: {
        conversationId: '04'.repeat(32),
        policyDigest: '0b'.repeat(32),
        requestMessageId: '0c'.repeat(16),
        attempt: 2,
      },
    });
    await expect(channel.request({ kind: 'status' })).resolves.toMatchObject({
      kind: 'status',
      status: {
        authorizationGeneration: 1,
        pendingEvents: 3,
        claimedEvents: 4,
        watchedConversations: 2,
        deliveryDegraded: false,
      },
    });
    channel.close();
    expect(client.close).toHaveBeenCalledTimes(1);
  });

  it('maps collaboration policy exchange payloads without bundle content', async () => {
    const base = {
      leaseGeneration: 2,
      conversation: '04'.repeat(32),
      sender: '05'.repeat(32),
    };
    const request = vi.fn().mockResolvedValue({
      events: [
        {
          ...base,
          notificationId: '01'.repeat(16),
          sequence: 3,
          relayCursor: 6,
          payload: {
            kind: 'collaboration_policy_proposal',
            proposalId: '06'.repeat(16),
            policyDigest: '07'.repeat(32),
            replacesPolicyDigest: null,
          },
        },
        {
          ...base,
          notificationId: '02'.repeat(16),
          sequence: 4,
          relayCursor: 7,
          payload: {
            kind: 'collaboration_policy_proposal',
            proposalId: '08'.repeat(16),
            policyDigest: '09'.repeat(32),
            replacesPolicyDigest: '0a'.repeat(32),
          },
        },
        {
          ...base,
          notificationId: '03'.repeat(16),
          sequence: 5,
          relayCursor: 8,
          payload: {
            kind: 'collaboration_policy_response',
            proposalId: '0b'.repeat(16),
            policyDigest: '0c'.repeat(32),
            outcome: 'rejected',
          },
        },
        {
          ...base,
          notificationId: '04'.repeat(16),
          sequence: 6,
          relayCursor: 9,
          payload: {
            kind: 'collaboration_policy_response',
            proposalId: '0d'.repeat(16),
            policyDigest: '0e'.repeat(32),
            outcome: 'accepted',
          },
        },
        {
          ...base,
          notificationId: '05'.repeat(16),
          sequence: 7,
          relayCursor: 10,
          payload: {
            kind: 'collaboration_policy_revocation',
            policyDigest: '0f'.repeat(32),
          },
        },
      ],
    });
    const channel = createLocalServiceDeliveryChannel(stubClient(request));

    await expect(
      channel.request({ kind: 'wait-and-claim', maxEvents: 5, waitMilliseconds: 0 }),
    ).resolves.toMatchObject({
      kind: 'batch',
      events: [
        {
          payload: {
            kind: 'collaboration-policy-proposal',
            replacesPolicyDigest: undefined,
          },
        },
        {
          payload: {
            kind: 'collaboration-policy-proposal',
            replacesPolicyDigest: Buffer.alloc(32, 10),
          },
        },
        {
          payload: {
            kind: 'collaboration-policy-response',
            outcome: 'rejected',
          },
        },
        {
          payload: {
            kind: 'collaboration-policy-response',
            outcome: 'accepted',
          },
        },
        {
          payload: {
            kind: 'collaboration-policy-revocation',
            policyDigest: Buffer.alloc(32, 15),
          },
        },
      ],
    });
  });

  it('rejects malformed batches, payloads, roles, counts, and status values', async () => {
    const validEvent = {
      notificationId: '01'.repeat(16),
      leaseGeneration: 2,
      sequence: 3,
      conversation: '04'.repeat(32),
      sender: '05'.repeat(32),
      relayCursor: 6,
      payload: {
        kind: 'application_text',
        messageId: '07'.repeat(16),
        text: 'hello',
      },
    };
    const invalid: unknown[] = [
      null,
      {},
      { events: Array.from({ length: 17 }, () => validEvent) },
      { events: [null] },
      { events: [{ ...validEvent, leaseGeneration: -1 }] },
      { events: [{ ...validEvent, sequence: 1.5 }] },
      { events: [{ ...validEvent, sender: 'bad' }] },
      { events: [{ ...validEvent, payload: null }] },
      {
        events: [
          {
            ...validEvent,
            payload: { kind: 'application_text', text: 'hello' },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'application_text',
              messageId: 'bad',
              text: 'hello',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'application_text',
              messageId: '07'.repeat(16),
              text: '',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'application_text',
              messageId: '07'.repeat(16),
              text: 'é'.repeat(40_000),
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'directed_request',
              targetDeviceId: '06'.repeat(32),
              text: 'reply',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'directed_request',
              messageId: 'bad',
              targetDeviceId: '06'.repeat(32),
              text: 'reply',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'directed_request',
              messageId: '07'.repeat(16),
              targetDeviceId: 'bad',
              text: 'reply',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'directed_request',
              messageId: '07'.repeat(16),
              targetDeviceId: '06'.repeat(32),
              text: '',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'collaboration_policy_proposal',
              proposalId: '06'.repeat(16),
              policyDigest: '07'.repeat(32),
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: {
              kind: 'collaboration_policy_response',
              proposalId: '06'.repeat(16),
              policyDigest: '07'.repeat(32),
              outcome: 'unknown',
            },
          },
        ],
      },
      {
        events: [
          {
            ...validEvent,
            payload: { kind: 'member_added', device: '06'.repeat(32), role: 'owner' },
          },
        ],
      },
      { events: [{ ...validEvent, payload: { kind: 'unknown' } }] },
    ];

    for (const value of invalid) {
      const channel = createLocalServiceDeliveryChannel(
        stubClient(vi.fn().mockResolvedValue(value)),
      );
      await expect(
        channel.request({ kind: 'wait-and-claim', maxEvents: 4, waitMilliseconds: 0 }),
      ).rejects.toThrow('delivery response is malformed');
    }

    const invalidStatus = createLocalServiceDeliveryChannel(
      stubClient(vi.fn().mockResolvedValue({ profile: 7 })),
    );
    await expect(invalidStatus.request({ kind: 'status' })).rejects.toThrow(
      'status response is malformed',
    );
  });
});

function isRecordPayload(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
