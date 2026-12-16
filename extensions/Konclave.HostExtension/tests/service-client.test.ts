import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  connectLocalService,
  LocalServiceError,
  LocalServiceProtocolError,
  LocalServiceUpgradeRequiredError,
  formatLocalServiceFailure,
  isDeliveryLaneOperation,
  localServiceErrorCodes,
  type LocalServiceClientOptions,
} from '../src/service/client.js';
import { localFailureDiagnostic } from '../src/service/failure-diagnostics.js';
import { createCopilotPolicyGate } from '../src/service/policy-enforcement.js';
import { collaborationTurnTokenLabel } from '../src/collaboration-contract.js';
import { FrameError, FrameReader, writeFrame } from '../src/service/framing.js';
import {
  privateKeyFromSeed,
  publicKeyFromRaw,
  rawPublicKey,
  signMessage,
  verifyMessage,
} from '../src/service/keys.js';
import {
  clientSigningMessage,
  encodeIssuerTranscript,
  encodeSessionTranscript,
  harnessWireValues,
  serviceSigningMessage,
  type HarnessKind,
  type SessionGrantRecord,
} from '../src/service/transcript.js';
import {
  connectInstalledService,
  connectInstalledClaudeCodeService,
  connectInstalledGenericService,
  selectGrantEvidence,
  validateGenericClientIdentity,
} from '../src/service/installed.js';

const handshakeFrameLimit = 256;
const rpcFrameLimit = 1_048_662;
const clientSeed = Buffer.from(Array.from({ length: 32 }, (_, index) => index));
const serviceSeed = Buffer.from(Array.from({ length: 32 }, (_, index) => index + 32));
const clientKey = privateKeyFromSeed(clientSeed);
const serviceKey = privateKeyFromSeed(serviceSeed);
const servicePublicKey = rawPublicKey(serviceKey);
const temporaryDirectories: string[] = [];

type RequestAction =
  | { readonly kind: 'respond'; readonly value: unknown }
  | { readonly kind: 'failure'; readonly wireCode: number }
  | { readonly kind: 'failure-drop'; readonly wireCode: number }
  | { readonly kind: 'malformed-json' }
  | { readonly kind: 'drop' }
  | { readonly kind: 'delay'; readonly milliseconds: number; readonly value: unknown }
  | { readonly kind: 'defer'; readonly release: Promise<void>; readonly value: unknown }
  | { readonly kind: 'silent' };

interface ReceivedRequest {
  readonly requestId: Buffer;
  readonly operation: string;
  readonly payload: unknown;
}

interface TestService {
  readonly endpoint: string;
  issuedGrantCount(): number;
  disconnectClients(): Promise<void>;
  resetAuthorization(): Promise<void>;
  close(): Promise<void>;
}

interface TestServiceOptions {
  readonly persistentSessions?: boolean;
  readonly grantLifetimeMs?: number;
  readonly maximumGrantIssues?: number;
  readonly grantResponsesToDrop?: number;
  readonly userPresenceResponsesToDrop?: number;
  readonly stallUserPresenceBegin?: boolean;
  readonly userPresenceBeginResult?: (value: Record<string, unknown>) => unknown;
  readonly observeIssuerClientInstance?: (clientInstance: Buffer) => void;
  readonly observeGrantRequest?: (request: ReceivedRequest) => void;
  readonly observeUserPresenceRequest?: (request: ReceivedRequest) => void;
}

interface PendingUserPresence {
  readonly binding: Buffer;
  readonly bindingDigest: Buffer;
  readonly challenge: Buffer;
  readonly profile: string;
  readonly sessionPublicKey: Buffer;
  readonly harness: HarnessKind;
}

interface CompletedUserPresence {
  readonly payload: string;
  readonly grant: SessionGrantRecord;
}

function endpoint(): string {
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\konclave-client-test-${randomBytes(12).toString('hex')}`;
  }
  const directory = mkdtempSync(join(tmpdir(), 'konclave-client-test-'));
  temporaryDirectories.push(directory);
  return join(directory, 'service.sock');
}

function decodeIssuerHello(frame: Buffer) {
  if (frame.readUInt8(0) !== 5 || frame.readUInt16BE(1) !== 2) {
    throw new Error('expected issuer hello');
  }
  return {
    issuerKeyId: Buffer.from(frame.subarray(3, 19)),
    issuerKeyVersion: frame.readUInt32BE(19),
    issuerPublicKey: Buffer.from(frame.subarray(23, 55)),
    clientInstance: Buffer.from(frame.subarray(55, 71)),
    harness: harness(frame.readUInt16BE(71)),
    clientChallenge: Buffer.from(frame.subarray(73)),
  };
}

function decodeSessionHello(frame: Buffer): {
  grant: SessionGrantRecord;
  clientInstance: Buffer;
  clientChallenge: Buffer;
} {
  if (frame.readUInt8(0) !== 6 || frame.readUInt16BE(1) !== 2) {
    throw new Error('expected session hello');
  }
  let offset = 3;
  const grantId = Buffer.from(frame.subarray(offset, (offset += 16)));
  const issuerKeyId = Buffer.from(frame.subarray(offset, (offset += 16)));
  const issuerKeyVersion = frame.readUInt32BE(offset);
  offset += 4;
  const sessionPublicKey = Buffer.from(frame.subarray(offset, (offset += 32)));
  const grantHarness = harness(frame.readUInt16BE(offset));
  offset += 2;
  const profileLength = frame.readUInt16BE(offset);
  offset += 2;
  const profile = frame.subarray(offset, (offset += profileLength)).toString('ascii');
  const evidence = frame.readUInt8(offset);
  offset += 1;
  const policyVersion = frame.readBigUInt64BE(offset);
  offset += 8;
  const issuedAtUnixMilliseconds = frame.readBigUInt64BE(offset);
  offset += 8;
  const expiresAtUnixMilliseconds = frame.readBigUInt64BE(offset);
  offset += 8;
  const capabilities = frame.readBigUInt64BE(offset);
  offset += 8;
  return {
    grant: {
      grantId,
      issuerKeyId,
      issuerKeyVersion,
      profile,
      sessionPublicKey,
      harness: grantHarness,
      evidence,
      policyVersion,
      issuedAtUnixMilliseconds,
      expiresAtUnixMilliseconds,
      capabilities,
    },
    clientInstance: Buffer.from(frame.subarray(offset, (offset += 16))),
    clientChallenge: Buffer.from(frame.subarray(offset)),
  };
}

function harness(value: number): HarnessKind {
  switch (value) {
    case 1:
      return 'copilot';
    case 2:
      return 'claude-code';
    case 3:
      return 'codex';
    case 4:
      return 'generic';
    case 5:
      return 'a2a-gateway';
    default:
      throw new Error('unknown harness');
  }
}

function decodeRequest(frame: Buffer): ReceivedRequest {
  if (frame.readUInt8(0) !== 16) {
    throw new Error('expected local service request');
  }
  const requestId = Buffer.from(frame.subarray(1, 17));
  const operationLength = frame.readUInt8(17);
  const operationStart = 18;
  const payloadLengthOffset = operationStart + operationLength;
  const payloadStart = payloadLengthOffset + 4;
  const payloadLength = frame.readUInt32BE(payloadLengthOffset);
  const payload = frame.subarray(payloadStart);
  if (payload.length !== payloadLength) {
    throw new Error('request payload length did not match');
  }
  return {
    requestId,
    operation: frame.subarray(operationStart, payloadLengthOffset).toString('ascii'),
    payload: JSON.parse(payload.toString('utf8')) as unknown,
  };
}

function success(requestId: Buffer, payload: Buffer): Buffer {
  const header = Buffer.alloc(21);
  header.writeUInt8(32, 0);
  requestId.copy(header, 1);
  header.writeUInt32BE(payload.length, 17);
  return Buffer.concat([header, payload]);
}

function failure(requestId: Buffer, wireCode: number): Buffer {
  const response = Buffer.alloc(19);
  response.writeUInt8(33, 0);
  requestId.copy(response, 1);
  response.writeUInt16BE(wireCode, 17);
  return response;
}

async function serveConnection(
  socket: Socket,
  action: (request: ReceivedRequest) => RequestAction,
  grants: Map<string, SessionGrantRecord>,
  observeControl: ((request: ReceivedRequest) => void) | undefined,
  observeGrantIssued: () => void,
  grantLifetimeMs: number,
  grantIssueAllowed: () => boolean,
  dropGrantResponse: () => boolean,
  dropUserPresenceResponse: () => boolean,
  observeIssuerClientInstance: ((clientInstance: Buffer) => void) | undefined,
  observeGrantRequest: ((request: ReceivedRequest) => void) | undefined,
  observeUserPresenceRequest: ((request: ReceivedRequest) => void) | undefined,
  stallUserPresenceBegin: boolean,
  userPresenceBeginResult: ((value: Record<string, unknown>) => unknown) | undefined,
  pendingUserPresence: Map<string, PendingUserPresence>,
  completedUserPresence: Map<string, CompletedUserPresence>,
  persistentSessions: boolean,
): Promise<void> {
  const reader = new FrameReader(socket, handshakeFrameLimit + 4);
  const helloFrame = await reader.read(handshakeFrameLimit);
  const serviceChallenge = randomBytes(32);
  await writeFrame(
    socket,
    Buffer.concat([Buffer.from([2]), servicePublicKey, serviceChallenge]),
    handshakeFrameLimit,
  );

  let transcript: Buffer;
  let verificationKey = clientKey;
  let issuer = false;
  let accepted = true;
  let sessionGrant: SessionGrantRecord | undefined;
  if (helloFrame.readUInt8(0) === 5) {
    const hello = decodeIssuerHello(helloFrame);
    observeIssuerClientInstance?.(hello.clientInstance);
    transcript = encodeIssuerTranscript({
      ...hello,
      serviceChallenge,
      serviceKey: servicePublicKey,
    });
    issuer = true;
  } else {
    const hello = decodeSessionHello(helloFrame);
    sessionGrant = hello.grant;
    const known = grants.get(hello.grant.grantId.toString('hex'));
    if (!known || JSON.stringify(grantJson(known)) !== JSON.stringify(grantJson(hello.grant))) {
      accepted = false;
    }
    transcript = encodeSessionTranscript({
      ...hello,
      serviceChallenge,
      serviceKey: servicePublicKey,
    });
    verificationKey = publicKeyFromRaw(hello.grant.sessionPublicKey);
  }
  const auth = await reader.read(handshakeFrameLimit);
  if (
    auth.readUInt8(0) !== 3 ||
    !verifyMessage(verificationKey, clientSigningMessage(transcript), auth.subarray(1))
  ) {
    throw new Error('client authentication failed');
  }
  await writeFrame(
    socket,
    Buffer.concat([
      Buffer.from([accepted ? 4 : 7]),
      signMessage(serviceKey, serviceSigningMessage(transcript)),
    ]),
    handshakeFrameLimit,
  );
  if (!accepted) {
    return;
  }
  reader.setBufferLimit(rpcFrameLimit + 4);

  let request = decodeRequest(await reader.read(rpcFrameLimit));
  if (issuer) {
    if (request.operation === 'authorization.user_presence.begin') {
      observeUserPresenceRequest?.(request);
      if (
        typeof request.payload !== 'object' ||
        request.payload === null ||
        Array.isArray(request.payload)
      ) {
        throw new Error('user-presence begin request was malformed');
      }
      const values = request.payload as Record<string, unknown>;
      const sessionPublicKey = Buffer.from(String(values.sessionPublicKey), 'hex');
      if (sessionPublicKey.length !== 32) {
        throw new Error('user-presence session key was malformed');
      }
      const binding = Buffer.concat([request.requestId, sessionPublicKey, randomBytes(32)]);
      const bindingDigest = randomBytes(32);
      const challenge = randomBytes(32);
      pendingUserPresence.set(request.requestId.toString('hex'), {
        binding,
        bindingDigest,
        challenge,
        profile: String(values.profile),
        sessionPublicKey,
        harness: String(values.harness) as HarnessKind,
      });
      const issuedAt = Date.now();
      const beginResult = {
        beginRequestId: request.requestId.toString('hex'),
        binding: binding.toString('hex'),
        bindingDigest: bindingDigest.toString('hex'),
        challenge: challenge.toString('hex'),
        provider: 'windows-native-webauthn-v1',
        credentialDigest: Buffer.alloc(32, 0x5a).toString('hex'),
        policyVersion: 1,
        issuedAtUnixMilliseconds: issuedAt,
        challengeExpiresAtUnixMilliseconds: issuedAt + 120_000,
        grantExpiresAtUnixMilliseconds: issuedAt + grantLifetimeMs,
        webAuthnRequest: {
          challenge: challenge.toString('base64url'),
          rpId: 'konclave.local',
        },
      };
      const response =
        userPresenceBeginResult === undefined ? beginResult : userPresenceBeginResult(beginResult);
      if (stallUserPresenceBegin) {
        await once(socket, 'close');
        return;
      }
      await writeFrame(
        socket,
        success(request.requestId, Buffer.from(JSON.stringify(response), 'utf8')),
        rpcFrameLimit,
      );
      request = decodeRequest(await reader.read(rpcFrameLimit));
    }
    if (request.operation === 'authorization.user_presence.complete') {
      observeUserPresenceRequest?.(request);
      if (
        typeof request.payload !== 'object' ||
        request.payload === null ||
        Array.isArray(request.payload)
      ) {
        throw new Error('user-presence completion request was malformed');
      }
      const serializedPayload = JSON.stringify(request.payload);
      const completionKey = request.requestId.toString('hex');
      const completed = completedUserPresence.get(completionKey);
      if (completed !== undefined) {
        if (completed.payload !== serializedPayload) {
          await writeFrame(socket, failure(request.requestId, 8), rpcFrameLimit);
          return;
        }
        await writeFrame(
          socket,
          success(
            request.requestId,
            Buffer.from(JSON.stringify(grantJson(completed.grant)), 'utf8'),
          ),
          rpcFrameLimit,
        );
        return;
      }
      const values = request.payload as Record<string, unknown>;
      const pending = pendingUserPresence.get(String(values.beginRequestId));
      const signature = Buffer.from(String(values.sessionSignature), 'hex');
      if (
        pending === undefined ||
        String(values.bindingDigest) !== pending.bindingDigest.toString('hex') ||
        String(values.challenge) !== pending.challenge.toString('hex') ||
        signature.length !== 64 ||
        !verifyMessage(publicKeyFromRaw(pending.sessionPublicKey), pending.binding, signature) ||
        typeof values.assertion !== 'object' ||
        values.assertion === null ||
        Array.isArray(values.assertion)
      ) {
        await writeFrame(socket, failure(request.requestId, 8), rpcFrameLimit);
        return;
      }
      if (!grantIssueAllowed()) {
        await writeFrame(socket, failure(request.requestId, 13), rpcFrameLimit);
        return;
      }
      const grant: SessionGrantRecord = {
        grantId: randomBytes(16),
        issuerKeyId: Buffer.alloc(16, 7),
        issuerKeyVersion: 1,
        profile: pending.profile,
        sessionPublicKey: pending.sessionPublicKey,
        harness: pending.harness,
        evidence: 2,
        policyVersion: 1n,
        issuedAtUnixMilliseconds: BigInt(Date.now()),
        expiresAtUnixMilliseconds: BigInt(Date.now() + grantLifetimeMs),
        capabilities: 15n,
      };
      observeGrantIssued();
      pendingUserPresence.delete(String(values.beginRequestId));
      grants.set(grant.grantId.toString('hex'), grant);
      completedUserPresence.set(completionKey, {
        payload: serializedPayload,
        grant,
      });
      if (dropUserPresenceResponse()) {
        socket.destroy();
        return;
      }
      await writeFrame(
        socket,
        success(request.requestId, Buffer.from(JSON.stringify(grantJson(grant)), 'utf8')),
        rpcFrameLimit,
      );
      return;
    }
    if (request.operation !== 'authorization.grant.issue') {
      throw new Error('issuer requested an operational method');
    }
    if (
      typeof request.payload !== 'object' ||
      request.payload === null ||
      Array.isArray(request.payload)
    ) {
      throw new Error('grant request was malformed');
    }
    observeGrantRequest?.(request);
    const values = request.payload as Record<string, unknown>;
    if (!grantIssueAllowed()) {
      await writeFrame(socket, failure(request.requestId, 13), rpcFrameLimit);
      return;
    }
    const profile = String(values.profile);
    const sessionPublicKey = Buffer.from(String(values.sessionPublicKey), 'hex');
    const grant: SessionGrantRecord = {
      grantId: randomBytes(16),
      issuerKeyId: Buffer.alloc(16, 7),
      issuerKeyVersion: 1,
      profile,
      sessionPublicKey,
      harness: String(values.harness) as HarnessKind,
      evidence: 1,
      policyVersion: 1n,
      issuedAtUnixMilliseconds: BigInt(Date.now()),
      expiresAtUnixMilliseconds: BigInt(Date.now() + grantLifetimeMs),
      capabilities: 15n,
    };
    observeGrantIssued();
    grants.set(grant.grantId.toString('hex'), grant);
    if (dropGrantResponse()) {
      socket.destroy();
      return;
    }
    await writeFrame(
      socket,
      success(request.requestId, Buffer.from(JSON.stringify(grantJson(grant)), 'utf8')),
      rpcFrameLimit,
    );
    return;
  }
  const respond = async (current: ReceivedRequest): Promise<void> => {
    if (current.operation === 'request.cancel') {
      observeControl?.(current);
      await writeFrame(
        socket,
        success(current.requestId, Buffer.from('{"state":"reconciling"}', 'utf8')),
        rpcFrameLimit,
      );
      return;
    }
    if (current.operation === 'authorization.grant.retire') {
      observeControl?.(current);
      await writeFrame(
        socket,
        success(current.requestId, Buffer.from('{"retired":true}', 'utf8')),
        rpcFrameLimit,
      );
      return;
    }
    const next = action(current);
    switch (next.kind) {
      case 'respond':
        await writeFrame(
          socket,
          success(current.requestId, Buffer.from(JSON.stringify(next.value), 'utf8')),
          rpcFrameLimit,
        );
        return;
      case 'malformed-json':
        await writeFrame(socket, success(current.requestId, Buffer.from('{')), rpcFrameLimit);
        return;
      case 'failure':
        await writeFrame(socket, failure(current.requestId, next.wireCode), rpcFrameLimit);
        return;
      case 'failure-drop':
        await writeFrame(socket, failure(current.requestId, next.wireCode), rpcFrameLimit);
        socket.destroy();
        return;
      case 'drop':
        socket.destroy();
        return;
      case 'delay':
        await new Promise((resolve) => setTimeout(resolve, next.milliseconds));
        await writeFrame(
          socket,
          success(current.requestId, Buffer.from(JSON.stringify(next.value), 'utf8')),
          rpcFrameLimit,
        );
        return;
      case 'defer':
        await next.release;
        await writeFrame(
          socket,
          success(current.requestId, Buffer.from(JSON.stringify(next.value), 'utf8')),
          rpcFrameLimit,
        );
        return;
      case 'silent':
        await once(socket, 'close');
    }
  };
  while (!socket.destroyed) {
    if (sessionGrant && sessionGrant.expiresAtUnixMilliseconds <= BigInt(Date.now())) {
      await writeFrame(socket, failure(request.requestId, 3), rpcFrameLimit);
      return;
    }
    await respond(request);
    if (!persistentSessions || socket.destroyed) {
      return;
    }
    request = decodeRequest(await reader.read(rpcFrameLimit));
  }

  function grantJson(grant: SessionGrantRecord): Record<string, string | number> {
    return {
      grantId: grant.grantId.toString('hex'),
      issuerKeyId: grant.issuerKeyId.toString('hex'),
      issuerKeyVersion: grant.issuerKeyVersion,
      profile: grant.profile,
      sessionPublicKey: grant.sessionPublicKey.toString('hex'),
      harness: grant.harness,
      evidence: grant.evidence,
      policyVersion: Number(grant.policyVersion),
      issuedAtUnixMilliseconds: Number(grant.issuedAtUnixMilliseconds),
      expiresAtUnixMilliseconds: Number(grant.expiresAtUnixMilliseconds),
      capabilities: Number(grant.capabilities),
    };
  }
}

async function startService(
  action: (request: ReceivedRequest, connection: number) => RequestAction,
  observeControl?: (request: ReceivedRequest) => void,
  options: TestServiceOptions = {},
): Promise<TestService> {
  const path = endpoint();
  const sockets = new Set<Socket>();
  const tasks: Promise<void>[] = [];
  const grants = new Map<string, SessionGrantRecord>();
  const pendingUserPresence = new Map<string, PendingUserPresence>();
  const completedUserPresence = new Map<string, CompletedUserPresence>();
  let issuedGrantCount = 0;
  let droppedGrantResponses = 0;
  let droppedUserPresenceResponses = 0;
  let sessionConnections = 0;
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    tasks.push(
      serveConnection(
        socket,
        (request) => {
          const connection = sessionConnections;
          sessionConnections += 1;
          return action(request, connection);
        },
        grants,
        observeControl,
        () => {
          issuedGrantCount += 1;
        },
        options.grantLifetimeMs ?? 3_600_000,
        () =>
          options.maximumGrantIssues === undefined || issuedGrantCount < options.maximumGrantIssues,
        () => {
          if (droppedGrantResponses >= (options.grantResponsesToDrop ?? 0)) {
            return false;
          }
          droppedGrantResponses += 1;
          return true;
        },
        () => {
          if (droppedUserPresenceResponses >= (options.userPresenceResponsesToDrop ?? 0)) {
            return false;
          }
          droppedUserPresenceResponses += 1;
          return true;
        },
        options.observeIssuerClientInstance,
        options.observeGrantRequest,
        options.observeUserPresenceRequest,
        options.stallUserPresenceBegin ?? false,
        options.userPresenceBeginResult,
        pendingUserPresence,
        completedUserPresence,
        options.persistentSessions ?? false,
      ).catch((error: unknown) => {
        if (error instanceof FrameError && error.failure === 'closed') {
          return;
        }
        throw error;
      }),
    );
  });
  server.listen(path);
  await once(server, 'listening');

  const disconnectClients = async () => {
    const closing = [...sockets].map(async (socket) => {
      const closed = once(socket, 'close');
      socket.destroy();
      await closed;
    });
    await Promise.all(closing);
  };

  return {
    endpoint: path,
    issuedGrantCount: () => issuedGrantCount,
    disconnectClients,
    async resetAuthorization() {
      grants.clear();
      pendingUserPresence.clear();
      completedUserPresence.clear();
      await disconnectClients();
    },
    async close() {
      for (const socket of sockets) {
        socket.destroy();
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await Promise.all(tasks);
    },
  };
}

async function startLegacyService(): Promise<TestService> {
  const path = endpoint();
  const sockets = new Set<Socket>();
  const tasks: Promise<void>[] = [];
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    tasks.push(
      (async () => {
        const reader = new FrameReader(socket, handshakeFrameLimit + 4);
        await reader.read(handshakeFrameLimit);
        socket.destroy();
      })(),
    );
  });
  server.listen(path);
  await once(server, 'listening');
  return {
    endpoint: path,
    issuedGrantCount: () => 0,
    async disconnectClients() {},
    async resetAuthorization() {},
    async close() {
      for (const socket of sockets) {
        socket.destroy();
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await Promise.all(tasks);
    },
  };
}

async function startStalledService(): Promise<TestService> {
  const path = endpoint();
  const sockets = new Set<Socket>();
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.listen(path);
  await once(server, 'listening');
  return {
    endpoint: path,
    issuedGrantCount: () => 0,
    async disconnectClients() {},
    async resetAuthorization() {},
    async close() {
      for (const socket of sockets) {
        socket.destroy();
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function clientOptions(service: TestService): LocalServiceClientOptions {
  return {
    endpoint: service.endpoint,
    issuerKeyId: Buffer.alloc(16, 7),
    issuerKeyVersion: 1,
    signingKey: clientKey,
    serviceKey: servicePublicKey,
    harness: 'copilot',
    profile: 'session-test',
    deadlineMs: 1_000,
    reconnectDelayMs: 0,
  };
}

function writeInstalledConfig(
  service: TestService,
  acceptedEvidence: readonly (readonly string[])[],
  includeUserPresenceHelper = true,
): { readonly directory: string; readonly serviceConfigFile: string } {
  const directory = mkdtempSync(join(tmpdir(), 'konclave-installed-client-test-'));
  temporaryDirectories.push(directory);
  const issuerKeyFile = join(directory, 'account-issuer.key');
  const serviceConfigFile = join(directory, 'konclave.service.json');
  writeFileSync(issuerKeyFile, clientSeed, { mode: 0o600 });
  writeFileSync(
    serviceConfigFile,
    JSON.stringify({
      schemaVersion: 2,
      endpoint: service.endpoint,
      issuerKeyId: '07'.repeat(16),
      issuerKeyVersion: 1,
      harness: 'copilot',
      serviceKey: servicePublicKey.toString('hex'),
      issuerKeyFile,
      ...(includeUserPresenceHelper ? { userPresenceHelper: process.execPath } : {}),
      authorizationPolicy: {
        version: 1,
        acceptedEvidence,
      },
    }),
    { mode: 0o600 },
  );
  return { directory, serviceConfigFile };
}

afterEach(() => {
  vi.restoreAllMocks();
  while (temporaryDirectories.length > 0) {
    const directory = temporaryDirectories.pop();
    if (directory) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

describe('shared local service client', () => {
  it('evaluates peer work through the real bounded client without reply-only fields', async () => {
    const received: ReceivedRequest[] = [];
    const service = await startService((request) => {
      received.push(request);
      return { kind: 'respond', value: { decision: 'allow', authorization: null } };
    });
    const client = await connectLocalService(clientOptions(service));
    try {
      const gate = createCopilotPolicyGate(client);
      const conversation = '11'.repeat(32);
      const policyDigest = '22'.repeat(32);
      const requestMessageId = '33'.repeat(16);
      const turnToken = '44'.repeat(16);
      gate.activate({
        conversation,
        policyDigest,
        policyName: 'peer-work',
        requestMessageId,
        attempt: 1,
        turnToken,
        workAllowed: true,
      });
      gate.observePrompt(
        `Konclave delivered 1 update\n${collaborationTurnTokenLabel}: ${turnToken}`,
      );
      const decision = await gate.hooks.onPreToolUse?.(
        {
          sessionId: 'session',
          timestamp: new Date(0),
          workingDirectory: 'workspace',
          toolName: 'powershell',
          toolArgs: { command: 'git status --short' },
        },
        { sessionId: 'session' },
      );
      expect(decision).toEqual({
        additionalContext: expect.stringContaining('normal Copilot permissions'),
      });
      expect(received).toHaveLength(1);
      expect(received[0]?.operation).toBe('collaboration.action.evaluate');
      expect(received[0]?.payload).toEqual({
        conversationId: conversation,
        policyDigest,
        action: 'session.work',
        resource: null,
        requestMessageId,
        attempt: 1,
      });
      expect(gate.lastDecision).toBe('authorized');
    } finally {
      client.close();
      await service.close();
    }
  });

  it('keeps the additive A2A gateway harness wire value distinct', () => {
    expect(harnessWireValues['a2a-gateway']).toBe(5);
  });

  it('selects a satisfiable installed grant flow without policy downgrade', () => {
    expect(
      selectGrantEvidence({ version: 1, acceptedEvidence: [['account_trusted']] }, 'linux'),
    ).toBe('account_trusted');
    expect(
      selectGrantEvidence(
        { version: 1, acceptedEvidence: [['user_presence', 'account_trusted']] },
        'win32',
      ),
    ).toBe('user_presence');
    expect(
      selectGrantEvidence({ version: 1, acceptedEvidence: [['user_presence']] }, 'win32'),
    ).toBe('user_presence');
    for (const [policy, platform] of [
      [{ version: 1, acceptedEvidence: [['user_presence']] }, 'linux'],
      [{ version: 1, acceptedEvidence: [['harness_attested']] }, 'win32'],
    ] as const) {
      expect(() => selectGrantEvidence(policy, platform)).toThrowError(
        expect.objectContaining({ code: 'required_evidence_unavailable' }),
      );
    }
  });

  it('connects the paved installed client through AccountTrusted policy', async () => {
    const service = await startService(() => ({
      kind: 'respond',
      value: { device_id: 'ac' },
    }));
    const installed = writeInstalledConfig(service, [['account_trusted']], false);

    const client = await connectInstalledService(
      { KONCLAVE_SERVICE_CONFIG_FILE: installed.serviceConfigFile },
      installed.directory,
      'session-test',
      process.platform,
    );

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ac' });
    await client.retire();
    await service.close();
  });

  it('requires an installed native helper only when policy selects UserPresence', async () => {
    const service = await startService(() => ({ kind: 'respond', value: {} }));
    const installed = writeInstalledConfig(service, [['user_presence']], false);

    await expect(
      connectInstalledService(
        { KONCLAVE_SERVICE_CONFIG_FILE: installed.serviceConfigFile },
        installed.directory,
        'session-test',
        'win32',
      ),
    ).rejects.toMatchObject({ code: 'required_evidence_unavailable' });

    await service.close();
  });

  it('bounds installed startup when a local endpoint accepts but never handshakes', async () => {
    const service = await startStalledService();
    const installed = writeInstalledConfig(service, [['account_trusted']], false);
    const started = Date.now();

    await expect(
      connectInstalledService(
        { KONCLAVE_SERVICE_CONFIG_FILE: installed.serviceConfigFile },
        installed.directory,
        'session-test',
        process.platform,
      ),
    ).rejects.toMatchObject({
      operation: 'handshake',
      code: 'deadline_exceeded',
    });

    expect(Date.now() - started).toBeLessThan(5_000);
    await service.close();
  });

  it('keeps operation deadlines independent from the startup transport budget', async () => {
    const service = await startService(() => ({
      kind: 'delay',
      milliseconds: 75,
      value: { device_id: 'startup-budget' },
    }));
    const client = await connectLocalService({
      ...clientOptions(service),
      startupDeadlineMs: 25,
    });

    await expect(client.request('get_identity', {})).resolves.toEqual({
      device_id: 'startup-budget',
    });

    client.close();
    await service.close();
  });

  it('connects an unsupported harness through the installed generic issuer', async () => {
    const grantRequests: ReceivedRequest[] = [];
    const service = await startService(
      () => ({
        kind: 'respond',
        value: { device_id: 'ac' },
      }),
      undefined,
      {
        observeGrantRequest: (request) => grantRequests.push(request),
      },
    );
    const directory = mkdtempSync(join(tmpdir(), 'konclave-generic-client-test-'));
    temporaryDirectories.push(directory);
    const issuerKeyFile = join(directory, 'account-issuer.key');
    const serviceConfigFile = join(directory, 'konclave.service.json');
    writeFileSync(issuerKeyFile, clientSeed, { mode: 0o600 });
    writeFileSync(
      serviceConfigFile,
      JSON.stringify({
        schemaVersion: 2,
        endpoint: service.endpoint,
        issuerKeyId: '07'.repeat(16),
        issuerKeyVersion: 1,
        harness: 'copilot',
        serviceKey: servicePublicKey.toString('hex'),
        issuerKeyFile,
        userPresenceHelper: process.execPath,
        authorizationPolicy: {
          version: 1,
          acceptedEvidence: [['account_trusted']],
        },
      }),
      { mode: 0o600 },
    );

    let suppliedProfile = 'generic-test';
    const identity = {
      get profile() {
        return suppliedProfile;
      },
      get profileMode() {
        suppliedProfile = 'session-0123456789abcdef01234567';
        return 'durable' as const;
      },
      get integrationLabel() {
        return 'future-harness.v1';
      },
    };
    const client = await connectInstalledGenericService(
      { KONCLAVE_SERVICE_CONFIG_FILE: serviceConfigFile },
      directory,
      identity,
    );

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ac' });
    expect(suppliedProfile).toBe('session-0123456789abcdef01234567');
    expect(grantRequests).toHaveLength(1);
    expect(grantRequests[0]?.operation).toBe('authorization.grant.issue');
    expect(grantRequests[0]?.payload).toMatchObject({
      profile: 'generic-test',
      harness: 'generic',
    });
    expect(Object.keys(grantRequests[0]?.payload as Record<string, unknown>).sort()).toEqual([
      'harness',
      'profile',
      'sessionPublicKey',
    ]);
    await client.retire();
    await service.close();

    await expect(
      connectInstalledGenericService({}, directory, {
        profile: 'session-0123456789abcdef01234567',
        profileMode: 'durable',
        integrationLabel: 'future-harness.v1',
      }),
    ).rejects.toMatchObject({ code: 'paved_profile_reserved' });
    await expect(
      connectInstalledGenericService({}, directory, {
        profile: 'generic-readable-name',
        profileMode: 'ephemeral',
        integrationLabel: 'future-harness.v1',
      }),
    ).rejects.toMatchObject({ code: 'ephemeral_profile_invalid' });
    for (const invalid of [
      null,
      undefined,
      {
        profile: 'generic-test',
        profileMode: 'unknown',
        integrationLabel: 'future-harness.v1',
      },
      {
        profile: 'generic-test',
        profileMode: 'durable',
        integrationLabel: 7,
      },
      {
        profile: 7,
        profileMode: 'durable',
        integrationLabel: 'future-harness.v1',
      },
    ]) {
      expect(() => Reflect.apply(validateGenericClientIdentity, undefined, [invalid])).toThrow(
        'invalid_arguments',
      );
    }
  });

  it('connects a Claude Code profile with Claude Code grant metadata', async () => {
    const grantRequests: ReceivedRequest[] = [];
    const service = await startService(
      () => ({
        kind: 'respond',
        value: { device_id: 'cc' },
      }),
      undefined,
      {
        observeGrantRequest: (request) => grantRequests.push(request),
      },
    );
    const directory = mkdtempSync(join(tmpdir(), 'konclave-claude-code-client-test-'));
    temporaryDirectories.push(directory);
    const issuerKeyFile = join(directory, 'account-issuer.key');
    const serviceConfigFile = join(directory, 'konclave.service.json');
    writeFileSync(issuerKeyFile, clientSeed, { mode: 0o600 });
    writeFileSync(
      serviceConfigFile,
      JSON.stringify({
        schemaVersion: 2,
        endpoint: service.endpoint,
        issuerKeyId: '07'.repeat(16),
        issuerKeyVersion: 1,
        harness: 'copilot',
        serviceKey: servicePublicKey.toString('hex'),
        issuerKeyFile,
        authorizationPolicy: {
          version: 1,
          acceptedEvidence: [['account_trusted']],
        },
      }),
      { mode: 0o600 },
    );

    const client = await connectInstalledClaudeCodeService(
      { KONCLAVE_SERVICE_CONFIG_FILE: serviceConfigFile },
      directory,
      'session-0123456789abcdef01234567',
    );

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'cc' });
    expect(grantRequests).toHaveLength(1);
    expect(grantRequests[0]?.payload).toMatchObject({
      profile: 'session-0123456789abcdef01234567',
      harness: 'claude-code',
    });
    await client.retire();
    await service.close();
  });

  it('bounds a stalled UserPresence challenge exchange without shortening the ceremony', async () => {
    let ceremonyRequests = 0;
    const service = await startService(() => ({ kind: 'respond', value: {} }), undefined, {
      stallUserPresenceBegin: true,
    });
    const started = Date.now();

    await expect(
      connectLocalService({
        ...clientOptions(service),
        grantEvidence: 'user_presence',
        grantDeadlineMs: 1_000,
        startupDeadlineMs: 25,
        requestUserPresence: async () => {
          ceremonyRequests += 1;
          return {};
        },
      }),
    ).rejects.toMatchObject({
      operation: 'authorization.user_presence.begin',
      code: 'deadline_exceeded',
    });

    expect(Date.now() - started).toBeLessThan(500);
    expect(ceremonyRequests).toBe(0);
    await service.close();
  });

  it('completes UserPresence on the challenge connection and uses evidence bit two', async () => {
    const authorizationRequests: ReceivedRequest[] = [];
    const issuerInstances: Buffer[] = [];
    const nativeRequests: unknown[] = [];
    const service = await startService(
      () => ({ kind: 'respond', value: { device_id: 'up' } }),
      undefined,
      {
        observeIssuerClientInstance: (clientInstance) =>
          issuerInstances.push(Buffer.from(clientInstance)),
        observeUserPresenceRequest: (request) => authorizationRequests.push(request),
      },
    );
    const client = await connectLocalService({
      ...clientOptions(service),
      grantEvidence: 'user_presence',
      grantDeadlineMs: 1_000,
      requestUserPresence: async (request) => {
        nativeRequests.push(request);
        return { credential: 'approved' };
      },
    });

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'up' });

    expect(issuerInstances).toHaveLength(1);
    expect(authorizationRequests.map((request) => request.operation)).toEqual([
      'authorization.user_presence.begin',
      'authorization.user_presence.complete',
    ]);
    expect(authorizationRequests[0]?.payload).toMatchObject({
      profile: 'session-test',
      harness: 'copilot',
      capabilities: 15,
    });
    expect(nativeRequests).toEqual([
      expect.objectContaining({
        rpId: 'konclave.local',
      }),
    ]);
    expect(authorizationRequests[1]?.payload).toMatchObject({
      assertion: { credential: 'approved' },
    });
    expect(service.issuedGrantCount()).toBe(1);

    await client.retire();
    await service.close();
  });

  it('retries the exact UserPresence completion without repeating the ceremony', async () => {
    const authorizationRequests: ReceivedRequest[] = [];
    const issuerInstances: Buffer[] = [];
    let ceremonyCount = 0;
    const service = await startService(
      () => ({ kind: 'respond', value: { device_id: 'retry' } }),
      undefined,
      {
        userPresenceResponsesToDrop: 1,
        observeIssuerClientInstance: (clientInstance) =>
          issuerInstances.push(Buffer.from(clientInstance)),
        observeUserPresenceRequest: (request) => authorizationRequests.push(request),
      },
    );
    const client = await connectLocalService({
      ...clientOptions(service),
      grantEvidence: 'user_presence',
      grantDeadlineMs: 1_000,
      requestUserPresence: async () => {
        ceremonyCount += 1;
        return { credential: 'approved-once' };
      },
    });

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'retry' });

    expect(ceremonyCount).toBe(1);
    expect(issuerInstances).toHaveLength(2);
    expect(issuerInstances[0]).toEqual(issuerInstances[1]);
    expect(authorizationRequests.map((request) => request.operation)).toEqual([
      'authorization.user_presence.begin',
      'authorization.user_presence.complete',
      'authorization.user_presence.complete',
    ]);
    expect(authorizationRequests[1]?.requestId).toEqual(authorizationRequests[2]?.requestId);
    expect(authorizationRequests[1]?.payload).toEqual(authorizationRequests[2]?.payload);
    expect(service.issuedGrantCount()).toBe(1);

    client.close();
    await service.close();
  });

  it('fails closed when UserPresence cannot produce a valid ceremony', async () => {
    const unavailable: TestService = {
      endpoint: endpoint(),
      issuedGrantCount: () => 0,
      disconnectClients: async () => {},
      resetAuthorization: async () => {},
      close: async () => {},
    };
    await expect(
      connectLocalService({
        ...clientOptions(unavailable),
        grantEvidence: 'user_presence',
        grantDeadlineMs: 1_000,
      }),
    ).rejects.toEqual(
      new LocalServiceError('authorization.user_presence.begin', 'required_evidence_unavailable'),
    );
    await expect(
      connectLocalService({
        ...clientOptions(unavailable),
        grantEvidence: 'user_presence',
        grantDeadlineMs: 0,
        requestUserPresence: async () => ({}),
      }),
    ).rejects.toThrow('grant deadline is invalid');

    const service = await startService(() => ({ kind: 'respond', value: {} }));
    await expect(
      connectLocalService({
        ...clientOptions(service),
        grantEvidence: 'user_presence',
        grantDeadlineMs: 1_000,
        requestUserPresence: async () => [],
      }),
    ).rejects.toBeInstanceOf(LocalServiceProtocolError);
    await service.close();
  });

  it('rejects malformed UserPresence challenge documents', async () => {
    const mutations: Array<(value: Record<string, unknown>) => unknown> = [
      () => null,
      (value) => ({ ...value, beginRequestId: '00'.repeat(16) }),
      (value) => ({ ...value, binding: '' }),
      (value) => ({ ...value, provider: '' }),
      (value) => ({ ...value, challengeExpiresAtUnixMilliseconds: value.issuedAtUnixMilliseconds }),
      (value) => ({ ...value, webAuthnRequest: [] }),
    ];
    for (const mutate of mutations) {
      const service = await startService(() => ({ kind: 'respond', value: {} }), undefined, {
        userPresenceBeginResult: mutate,
      });

      await expect(
        connectLocalService({
          ...clientOptions(service),
          grantEvidence: 'user_presence',
          grantDeadlineMs: 1_000,
          requestUserPresence: async () => ({ credential: 'unused' }),
        }),
      ).rejects.toBeInstanceOf(LocalServiceProtocolError);

      await service.close();
    }
  });

  it('redacts an unavailable endpoint from connection errors', async () => {
    const unavailable: TestService = {
      endpoint: endpoint(),
      issuedGrantCount: () => 0,
      disconnectClients: async () => {},
      resetAuthorization: async () => {},
      close: async () => {},
    };
    const error = await connectLocalService({
      ...clientOptions(unavailable),
      deadlineMs: 100,
    }).catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(Error);
    expect(String(error)).toContain('connection is unavailable');
    expect(String(error)).not.toContain(unavailable.endpoint);
  });

  it('reports that a reachable protocol-v1 service must be upgraded', async () => {
    const service = await startLegacyService();

    await expect(connectLocalService(clientOptions(service))).rejects.toBeInstanceOf(
      LocalServiceUpgradeRequiredError,
    );

    await service.close();
  });

  it('reuses one request identifier after a transport disconnect', async () => {
    const requests: ReceivedRequest[] = [];
    const service = await startService((request, connection) => {
      requests.push(request);
      return connection === 0
        ? { kind: 'drop' }
        : { kind: 'respond', value: { conversation_id: 'ab' } };
    });
    const client = await connectLocalService(clientOptions(service));

    await expect(client.request('create_conversation', {})).resolves.toEqual({
      conversation_id: 'ab',
    });
    expect(requests).toHaveLength(2);
    expect(requests[0]?.requestId).toEqual(requests[1]?.requestId);

    client.close();
    await service.close();
  });

  it('reuses the issuer client instance after a lost grant response', async () => {
    const issuerInstances: Buffer[] = [];
    const service = await startService(
      () => ({ kind: 'respond', value: { device_id: 'af' } }),
      undefined,
      {
        grantResponsesToDrop: 1,
        observeIssuerClientInstance: (clientInstance) => {
          issuerInstances.push(Buffer.from(clientInstance));
        },
      },
    );
    const client = await connectLocalService(clientOptions(service));

    expect(issuerInstances).toHaveLength(2);
    expect(issuerInstances[0]).toEqual(issuerInstances[1]);

    client.close();
    await service.close();
  });

  it('accepts an explicit request identifier for caller-driven reconciliation', async () => {
    const requests: ReceivedRequest[] = [];
    const service = await startService((request) => {
      requests.push(request);
      return { kind: 'respond', value: { device_id: 'ae' } };
    });
    const client = await connectLocalService(clientOptions(service));
    const requestId = Buffer.alloc(16, 0x42);

    await client.request('get_identity', {}, { requestId });
    await service.resetAuthorization();
    await client.request('get_identity', {}, { requestId });

    expect(requests).toHaveLength(2);
    expect(requests[0]?.requestId).toEqual(requestId);
    expect(requests[1]?.requestId).toEqual(requestId);
    await client.retire();
    await service.close();
  });

  it('reissues a grant after service authorization state restarts', async () => {
    const service = await startService(() => ({
      kind: 'respond',
      value: { device_id: 'ad' },
    }));
    const client = await connectLocalService(clientOptions(service));
    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ad' });

    await service.resetAuthorization();

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ad' });
    await client.retire();
    await service.close();
  });

  it('reconnects with a retained near-expiry grant without requesting a replacement', async () => {
    const service = await startService(
      () => ({
        kind: 'respond',
        value: { device_id: 'ad' },
      }),
      undefined,
      {
        grantLifetimeMs: 30_000,
        maximumGrantIssues: 1,
      },
    );
    const client = await connectLocalService(clientOptions(service));
    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ad' });

    await service.disconnectClients();

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ad' });
    expect(service.issuedGrantCount()).toBe(1);
    client.close();
    await service.close();
  });

  it.each(['interactive', 'delivery', 'concurrent'] as const)(
    'renews expired persistent connections when %s requests resume first',
    async (firstLane) => {
      const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now());
      const service = await startService(
        (request) => ({
          kind: 'respond',
          value: request.operation === 'delivery.claim' ? { events: [] } : { device_id: 'ad' },
        }),
        undefined,
        { persistentSessions: true, grantLifetimeMs: 30_000 },
      );
      const client = await connectLocalService(clientOptions(service));
      try {
        await client.request('get_identity', {});
        await client.request('delivery.claim', { maxEvents: 16, waitMilliseconds: 0 });
        expect(service.issuedGrantCount()).toBe(1);
        clock.mockReturnValue(Date.now() + 30_000);

        const interactive = () => client.request('get_identity', {});
        const delivery = () =>
          client.request('delivery.claim', { maxEvents: 16, waitMilliseconds: 0 });
        if (firstLane === 'concurrent') {
          await expect(Promise.all([interactive(), delivery()])).resolves.toEqual([
            { device_id: 'ad' },
            { events: [] },
          ]);
        } else if (firstLane === 'interactive') {
          await expect(interactive()).resolves.toEqual({ device_id: 'ad' });
          await expect(delivery()).resolves.toEqual({ events: [] });
        } else {
          await expect(delivery()).resolves.toEqual({ events: [] });
          await expect(interactive()).resolves.toEqual({ device_id: 'ad' });
        }
        expect(service.issuedGrantCount()).toBe(2);
      } finally {
        client.close();
        await service.close();
      }
    },
  );

  it('fails closed when an expired persistent session cannot obtain a new grant', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now());
    const requests: ReceivedRequest[] = [];
    const service = await startService(
      (request) => {
        requests.push(request);
        return { kind: 'respond', value: { device_id: 'ad' } };
      },
      undefined,
      { persistentSessions: true, grantLifetimeMs: 30_000, maximumGrantIssues: 1 },
    );
    const client = await connectLocalService(clientOptions(service));
    try {
      await client.request('get_identity', {});
      clock.mockReturnValue(Date.now() + 30_000);

      await expect(client.request('sync_short_code_pairing', {})).rejects.toMatchObject({
        code: 'issuer_disabled',
      });
      expect(requests).toHaveLength(1);
      expect(service.issuedGrantCount()).toBe(1);
    } finally {
      client.close();
      await service.close();
    }
  });

  it('waits for the actual terminal outcome after the response deadline', async () => {
    const service = await startService(() => ({
      kind: 'delay',
      milliseconds: 40,
      value: { device_id: 'cd' },
    }));
    const client = await connectLocalService(clientOptions(service));

    await expect(client.request('get_identity', {}, 25)).resolves.toEqual({ device_id: 'cd' });

    client.close();
    await service.close();
  });

  it('retries the same request when durable reconciliation is pending', async () => {
    const requests: ReceivedRequest[] = [];
    const service = await startService((request) => {
      requests.push(request);
      return requests.length === 1
        ? { kind: 'failure-drop', wireCode: 11 }
        : { kind: 'respond', value: { device_id: 'cf' } };
    });
    const client = await connectLocalService(clientOptions(service));

    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'cf' });

    expect(requests).toHaveLength(2);
    expect(requests[0]?.requestId).toEqual(requests[1]?.requestId);
    await client.retire();
    await service.close();
  });

  it('propagates caller cancellation without replacing a committed outcome', async () => {
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    let releaseOperation!: () => void;
    const operationRelease = new Promise<void>((resolve) => {
      releaseOperation = resolve;
    });
    let observeCancellation!: (request: ReceivedRequest) => void;
    const cancellation = new Promise<ReceivedRequest>((resolve) => {
      observeCancellation = resolve;
    });
    const service = await startService(
      () => {
        markStarted();
        return { kind: 'defer', release: operationRelease, value: { device_id: 'ce' } };
      },
      (request) => {
        if (request.operation === 'request.cancel') {
          observeCancellation(request);
        }
      },
    );
    const client = await connectLocalService(clientOptions(service));
    const controller = new AbortController();
    const operation = client.request('get_identity', {}, { signal: controller.signal });

    await started;
    controller.abort();
    await expect(cancellation).resolves.toMatchObject({
      operation: 'request.cancel',
      payload: expect.objectContaining({ reason: 'caller' }),
    });
    releaseOperation();
    await expect(operation).resolves.toEqual({ device_id: 'ce' });

    client.close();
    await service.close();
  });

  it('retires its exact grant before closing cleanly', async () => {
    let observeRetirement!: (request: ReceivedRequest) => void;
    const retirement = new Promise<ReceivedRequest>((resolve) => {
      observeRetirement = resolve;
    });
    const service = await startService(
      () => ({ kind: 'respond', value: {} }),
      (request) => {
        if (request.operation === 'authorization.grant.retire') {
          observeRetirement(request);
        }
      },
    );
    const client = await connectLocalService(clientOptions(service));

    await client.retire();

    await expect(retirement).resolves.toMatchObject({
      operation: 'authorization.grant.retire',
      payload: {},
    });
    expect(client.connected).toBe(false);
    await service.close();
  });

  it('never issues a replacement grant while retiring an authorization-lost session', async () => {
    const service = await startService(() => ({ kind: 'respond', value: {} }));
    const client = await connectLocalService(clientOptions(service));
    expect(service.issuedGrantCount()).toBe(1);

    await service.resetAuthorization();
    await client.retire();

    expect(service.issuedGrantCount()).toBe(1);
    expect(client.connected).toBe(false);
    await service.close();
  });

  it('destroys a malformed-response stream before reconnecting', async () => {
    const service = await startService((_request, connection) =>
      connection === 0
        ? { kind: 'malformed-json' }
        : { kind: 'respond', value: { device_id: 'ef' } },
    );
    const client = await connectLocalService(clientOptions(service));

    const failure = await client.request('get_identity', {}).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(LocalServiceProtocolError);
    expect(localFailureDiagnostic(failure)).toMatchObject({
      stage: 'response_decode',
      code: 'protocol_invalid',
      connectionReference: expect.stringMatching(/^[a-f0-9]{16}$/),
      requestSequence: 1,
    });
    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'ef' });

    client.close();
    await service.close();
  });

  it('keeps typed refusals and connection-local ordering without exposing request data', async () => {
    const service = await startService(() => ({ kind: 'failure', wireCode: 4 }), undefined, {
      persistentSessions: true,
    });
    const client = await connectLocalService(clientOptions(service));
    try {
      const first = await client.request('get_identity', {}).catch((error: unknown) => error);
      const second = await client
        .request('get_identity', { sentinel: 'PRIVATE-PAYLOAD' })
        .catch((error: unknown) => error);
      expect(first).toBeInstanceOf(LocalServiceError);
      expect(second).toBeInstanceOf(LocalServiceError);
      expect(localFailureDiagnostic(first)).toMatchObject({
        stage: 'response_decode',
        code: 'profile_unavailable',
        connectionReference: expect.stringMatching(/^[a-f0-9]{16}$/),
        requestSequence: 1,
      });
      expect(localFailureDiagnostic(second)).toMatchObject({
        connectionReference: localFailureDiagnostic(first)?.connectionReference,
        requestSequence: 2,
      });
      expect(formatLocalServiceFailure(second)).not.toContain('PRIVATE');
      expect(formatLocalServiceFailure(second)).not.toContain('get_identity');
    } finally {
      client.close();
      await service.close();
    }
  });

  it('correlates an actual closed frame without changing its retry classification', async () => {
    const service = await startService(() => ({ kind: 'drop' }));
    const client = await connectLocalService({ ...clientOptions(service), reconnectAttempts: 0 });
    try {
      const failure = await client.request('get_identity', {}).catch((error: unknown) => error);
      expect(failure).toBeInstanceOf(FrameError);
      expect(localFailureDiagnostic(failure)).toMatchObject({
        stage: 'response_read',
        code: 'channel_closed',
        connectionReference: expect.stringMatching(/^[a-f0-9]{16}$/),
        requestSequence: 1,
      });
      expect(formatLocalServiceFailure(failure)).toContain('may have committed');
    } finally {
      client.close();
      await service.close();
    }
  });

  it('uses a fresh delivery claim after reconnecting a lease-bound lane', async () => {
    const requests: ReceivedRequest[] = [];
    const service = await startService((request) => {
      requests.push(request);
      return requests.length === 1 ? { kind: 'drop' } : { kind: 'respond', value: { events: [] } };
    });
    const client = await connectLocalService(clientOptions(service));

    await expect(
      client.request('delivery.claim', { maxEvents: 16, waitMilliseconds: 0 }),
    ).rejects.toThrow();
    await expect(
      client.request('delivery.claim', { maxEvents: 16, waitMilliseconds: 0 }),
    ).resolves.toEqual({ events: [] });
    expect(requests).toHaveLength(2);
    expect(requests[0]?.requestId).not.toEqual(requests[1]?.requestId);

    client.close();
    await service.close();
  });

  it('does not let a delivery wait block an interactive operation', async () => {
    let markDeliveryStarted!: () => void;
    const deliveryStarted = new Promise<void>((resolve) => {
      markDeliveryStarted = resolve;
    });
    let releaseDelivery!: () => void;
    const deliveryRelease = new Promise<void>((resolve) => {
      releaseDelivery = resolve;
    });
    const service = await startService((request) => {
      if (request.operation === 'delivery.claim') {
        markDeliveryStarted();
        return { kind: 'defer', release: deliveryRelease, value: { events: [] } };
      }
      return { kind: 'respond', value: { device_id: 'aa' } };
    });
    const client = await connectLocalService(clientOptions(service));
    const delivery = client.request('delivery.claim', { maxEvents: 16, waitMilliseconds: 20 });

    await deliveryStarted;
    await expect(client.request('get_identity', {})).resolves.toEqual({ device_id: 'aa' });
    releaseDelivery();
    await expect(delivery).resolves.toEqual({ events: [] });

    client.close();
    await service.close();
  });

  it('routes turn authorization with delivery while action checks stay interactive', () => {
    expect(isDeliveryLaneOperation('delivery.claim')).toBe(true);
    expect(isDeliveryLaneOperation('delivery.heartbeat')).toBe(true);
    expect(isDeliveryLaneOperation('collaboration.turn.authorize')).toBe(true);
    expect(isDeliveryLaneOperation('collaboration.turn.complete')).toBe(true);
    expect(isDeliveryLaneOperation('collaboration.action.evaluate')).toBe(false);
    expect(isDeliveryLaneOperation('get_identity')).toBe(false);
  });

  it('surfaces finite service failures without treating them as protocol text', async () => {
    expect(localServiceErrorCodes).toEqual({
      1: 'invalid_request',
      2: 'unknown_operation',
      3: 'not_authorized',
      4: 'profile_unavailable',
      5: 'busy',
      6: 'deadline_exceeded',
      7: 'payload_too_large',
      8: 'conflict',
      9: 'internal',
      10: 'cancelled',
      11: 'reconciliation_pending',
      12: 'profile_suspended',
      13: 'issuer_disabled',
      14: 'required_evidence_unavailable',
      15: 'capacity',
    });
    const cases = [
      [5, 'busy'],
      [12, 'profile_suspended'],
      [13, 'issuer_disabled'],
      [14, 'required_evidence_unavailable'],
      [15, 'capacity'],
    ] as const;
    for (const [wireCode, code] of cases) {
      const service = await startService(() => ({
        kind: 'failure',
        wireCode,
      }));
      const client = await connectLocalService(clientOptions(service));

      await expect(client.request('get_identity', {})).rejects.toEqual(
        new LocalServiceError('get_identity', code),
      );

      client.close();
      await service.close();
    }
  });

  it('measures every valid JSON string and primitive shape before sending', async () => {
    const observed: ReceivedRequest[] = [];
    const service = await startService((request) => {
      observed.push(request);
      return { kind: 'respond', value: { accepted: true } };
    });
    const client = await connectLocalService(clientOptions(service));
    const nullPrototype: Record<string, unknown> = Object.create(null);
    nullPrototype.value = 'plain';
    const payload = {
      ascii: 'a',
      escaped: '"\\\b\t\n\u0001',
      surrogatePair: '😀',
      unmatchedHigh: '\ud800',
      unmatchedLow: '\udc00',
      twoByte: 'é',
      threeByte: '€',
      values: [true, false, null, 1],
      nullPrototype,
    };

    await expect(client.request('get_identity', payload)).resolves.toEqual({
      accepted: true,
    });
    expect(observed[0]?.payload).toEqual(payload);

    client.close();
    await service.close();
  });

  it('rejects invalid reconnect, request, and pinned-service inputs', async () => {
    const service = await startService(() => ({ kind: 'respond', value: {} }));
    await expect(
      connectLocalService({ ...clientOptions(service), reconnectAttempts: 4 }),
    ).rejects.toThrow('reconnect settings are invalid');
    await expect(
      connectLocalService({ ...clientOptions(service), reconnectDelayMs: -1 }),
    ).rejects.toThrow('reconnect settings are invalid');
    await expect(
      connectLocalService({ ...clientOptions(service), startupDeadlineMs: 0 }),
    ).rejects.toThrow('startup deadline is invalid');
    await expect(
      connectLocalService({ ...clientOptions(service), serviceKey: Buffer.alloc(32, 9) }),
    ).rejects.toBeInstanceOf(LocalServiceProtocolError);

    const client = await connectLocalService(clientOptions(service));
    expect(() => client.request('INVALID', {})).toThrow('operation name is invalid');
    await expect(client.request('get_identity', {}, 0)).rejects.toThrow(
      'request deadline is invalid',
    );
    await expect(
      client.request('get_identity', {}, { requestId: Buffer.alloc(15) }),
    ).rejects.toThrow('request identifier is invalid');
    const circular: { self?: unknown } = {};
    circular.self = circular;
    expect(() => client.request('get_identity', circular)).toThrow();
    expect(() => client.request('get_identity', { text: 'x'.repeat(1_100_000) })).toThrow(
      'payload_too_large',
    );
    expect(() => client.request('get_identity', { value: Number.NaN })).toThrow(
      'number is invalid',
    );
    expect(() => client.request('get_identity', { value: new Date() })).toThrow(
      'object is invalid',
    );
    expect(() => client.request('get_identity', { value: undefined })).toThrow('value is invalid');
    expect(() => client.request('get_identity', Array.from({ length: 4_097 }))).toThrow(
      'payload_too_large',
    );
    let nested: unknown = null;
    for (let depth = 0; depth < 34; depth += 1) {
      nested = [nested];
    }
    expect(() => client.request('get_identity', nested)).toThrow('nesting is invalid');
    client.close();
    client.close();
    expect(client.connected).toBe(false);
    const closedRequest = client.request('get_identity', {});
    await expect(closedRequest).rejects.toThrow('client is closed');
    const closedFailure = await closedRequest.catch((error: unknown) => error);
    expect(localFailureDiagnostic(closedFailure)).toEqual({
      stage: 'request_admission',
      code: 'client_closed',
    });

    await service.close();
  });
});
