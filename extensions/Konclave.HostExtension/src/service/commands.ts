import { createHash, randomBytes } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import { open, realpath, stat } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { TextDecoder } from 'node:util';

import type { CommandContext, CommandDefinition } from '@github/copilot-sdk';

import {
  createPairingClipboard,
  type ClipboardWriteReceipt,
  type PairingClipboard,
} from './clipboard.js';
import type { LocalServiceClient } from './client.js';
import { LocalServiceError } from './client.js';
import { formatLocalFailure, localFailureDiagnostic } from './failure-diagnostics.js';
import { parseServiceStatus } from './delivery.js';
import { formatMessageDeliveryStatus, getMessageDeliveryStatus } from './delivery-diagnostics.js';
import { isRecord, requireHexIdentifier } from './validation.js';
import { isRequestDeliveryOutcome, type RequestDeliveryOutcome } from './request-delivery.js';
import {
  acceptOffer,
  connectByLabel,
  declineOffer,
  deriveSessionAlias,
  listSessions,
  normalizeSessionLabel,
  pendingOffers,
  registerSession,
  type DiscoveredSession,
  type DiscoveryIdentity,
} from './discovery.js';
import {
  serviceOperations,
  trustedDeviceOperations,
  verificationOperations,
  wakeOperations,
} from './operations.js';
import {
  PairingHandoffError,
  pairingRendezvousTokenCharacters,
  parsePairingHandoff,
  renderPairingQr,
  type PairingHandoff,
} from './pairing-handoff.js';

/**
 * Deterministic `/konclave` commands.
 *
 * A command runs exactly what the operator asked for: it calls the shared client and
 * renders the bounded result. Nothing here prompts a model, injects a turn, or lets
 * command text reach the agent, so a command can never become an instruction channel.
 */

export interface CommandOutput {
  write(line: string, options?: CommandOutputOptions): Promise<void> | void;
}

export interface CommandOutputOptions {
  readonly ephemeral?: boolean;
}

export type CommandOutputMode = 'normal' | 'verbose';

interface CommandPresentation {
  readonly mode: CommandOutputMode;
  setMode(mode: CommandOutputMode): void;
  write(line: string, options?: CommandOutputOptions): Promise<void>;
  detail(line: string, options?: CommandOutputOptions): Promise<void>;
}

function createCommandPresentation(
  output: CommandOutput,
  initialMode: CommandOutputMode,
): CommandPresentation {
  let mode = initialMode;
  return {
    get mode() {
      return mode;
    },
    setMode(value) {
      mode = value;
    },
    async write(line, options) {
      await output.write(line, options);
    },
    async detail(line, options) {
      if (mode === 'verbose') {
        await output.write(line, options);
      }
    },
  };
}

export interface CommandDependencies {
  readonly client: LocalServiceClient;
  readonly output: CommandOutput;
  readonly outputMode?: CommandOutputMode;
  readonly nowUnixMilliseconds?: () => number;
  readonly sleep?: (milliseconds: number) => Promise<void>;
  readonly readPolicySource?: (path: string) => Promise<string>;
  readonly clipboard?: PairingClipboard;
  readonly terminalColumns?: () => number | undefined;
  readonly terminalInteractive?: () => boolean;
  /** This session's discovery identity; absent where the session cannot be discovered. */
  readonly discovery?: DiscoveryIdentity;
  /**
   * Leaves an already active conversation selected when a local connection completes,
   * for accepts the operator did not type.
   */
  readonly keepActiveConversation?: boolean;
  /** Learns that a command failed after its failure line was written. */
  readonly onFailure?: (error: unknown) => void;
}

export interface PolicySourceReadOptions {
  readonly workspace?: string;
  readonly afterInitialIdentity?: () => Promise<void>;
}

export interface RegisteredCommand extends CommandDefinition {
  handler(context: CommandContext): Promise<void>;
}

const maxArgumentLength = 128;
const maxArguments = 4;
const maxCommandBytes = 16 * 1024;
const maxCapabilityBytes = 8 * 1024;
const maxMessageBytes = 8 * 1024;
const maxDisplayedMessageCharacters = 2_048;
const maxDisplayedMessages = 10;
const maxDisplayedPolicyStatements = 20;
const maxPolicySourceBytes = 128 * 1024;
const maxPolicySourcePathBytes = 4_096;
const commandMessageRequestDomain = 'konclave:command-message-request:1\0';
const commandPolicyRequestDomain = 'konclave:command-policy-request:1\0';
const connectPollMilliseconds = 500;
const connectProgressIntervalMilliseconds = 30_000;
const maxConnectIterations = 2_400;
const maxConnectWaitMilliseconds = 20 * 60 * 1_000;
const pairingIdCharacters = 32;
const shortCodeAttemptIdCharacters = 32;
const messageIdCharacters = 32;
const conversationIdCharacters = 64;
const deviceIdCharacters = 64;
const repeatPairingOperationIdCharacters = 32;
const maxTrustedDeviceAliasBytes = 32;
const policyProposalIdCharacters = 32;
const policyDigestCharacters = 64;
const uint64Maximum = 18_446_744_073_709_551_615n;

type ConversationRole = 'administrator' | 'member';
type PairingLocalRole = 'joiner' | 'inviter';

const pairingPhases = [
  'joiner_awaiting_invitation',
  'joiner_awaiting_inviter_authorization',
  'joiner_awaiting_welcome',
  'inviter_awaiting_authorization',
  'inviter_awaiting_join_proof',
  'inviter_awaiting_completion',
  'compensating',
  'completed',
  'cancelled',
] as const;
type PairingPhase = (typeof pairingPhases)[number];

class ConnectTimeoutError extends Error {}

interface PairingStatus {
  readonly pairingId: string;
  readonly localRole: PairingLocalRole;
  readonly phase: PairingPhase;
  readonly joinerDeviceId: string;
  readonly requestedRole: ConversationRole;
  readonly inviterDeviceId: string | undefined;
  readonly grantedRole: ConversationRole | undefined;
  readonly conversationId: string | undefined;
  readonly authorizationDeadlineUnixSeconds: number;
  readonly completionDeadlineUnixSeconds: number | undefined;
}

type ShortCodeRole = 'creator' | 'claimant';

const shortCodePhases = [
  'creator_awaiting_claim',
  'creator_awaiting_finalization',
  'creator_awaiting_confirmation',
  'creator_publishing_capability',
  'creator_completed',
  'claimant_claiming',
  'claimant_awaiting_response',
  'claimant_awaiting_creator_identity',
  'claimant_awaiting_confirmation',
  'claimant_taking_capability',
  'claimant_completed',
  'cancelling',
  'cancelled',
] as const;
type ShortCodePhase = (typeof shortCodePhases)[number];

interface ShortCodePairingStatus {
  readonly attemptId: string;
  readonly localRole: ShortCodeRole;
  readonly phase: ShortCodePhase;
  readonly localDeviceId: string;
  readonly peerDeviceId: string | undefined;
  readonly sas: string | undefined;
  readonly deadlineUnixSeconds: number;
  readonly localConfirmed: boolean;
  readonly peerConfirmed: boolean;
  readonly pairingId: string | undefined;
}

type RepeatPairingRole = 'initiator' | 'responder';
type TrustedDeviceStatus = 'active' | 'removed' | 'root_mismatch' | 'unsupported';

const repeatPairingPhases = [
  'initiator_sending_request',
  'initiator_awaiting_response',
  'initiator_redeeming_capability',
  'initiator_creating_conversation',
  'initiator_pairing',
  'responder_issuing_capability',
  'responder_reserving_pairing',
  'responder_sending_response',
  'responder_pairing',
  'completed',
  'cancelling',
  'cancelled',
] as const;
type RepeatPairingPhase = (typeof repeatPairingPhases)[number];

interface RepeatPairingStatus {
  readonly operationId: string;
  readonly role: RepeatPairingRole;
  readonly phase: RepeatPairingPhase;
  readonly peerDeviceId: string;
  readonly conversationId: string;
  readonly pairingId: string | undefined;
  readonly deadlineUnixSeconds: number;
}

interface TrustedDevice {
  readonly alias: string;
  readonly deviceId: string;
  readonly status: TrustedDeviceStatus;
}

interface MessageSummary {
  readonly messageId: string;
  readonly senderDeviceId: string;
  readonly cursor: number;
  readonly sentAtUnixMilliseconds: number;
  readonly direction: 'inbound' | 'outbound';
  readonly content: MessageContentSummary;
  readonly duplicate: boolean;
}

interface HistoryInstant {
  readonly unixMilliseconds: number;
  readonly utc: string;
  readonly chronologicalKey: string;
}

interface HistoryArguments {
  readonly identifiers: readonly string[];
  readonly order: 'asc' | 'desc';
  readonly beforeCursor: number | undefined;
  readonly since: HistoryInstant | undefined;
  readonly until: HistoryInstant | undefined;
}

type MessageContentSummary =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'directed-request'; readonly targetDeviceId: string; readonly text: string }
  | {
      readonly kind: 'request-delivery-outcome';
      readonly requestMessageId: string;
      readonly outcome: RequestDeliveryOutcome;
    }
  | {
      readonly kind: 'collaboration-policy-proposal';
      readonly proposalId: string;
      readonly policyDigest: string;
      readonly replacesPolicyDigest: string | undefined;
    }
  | {
      readonly kind: 'collaboration-policy-response';
      readonly proposalId: string;
      readonly policyDigest: string;
      readonly outcome: 'accepted' | 'rejected';
    }
  | { readonly kind: 'collaboration-policy-revocation'; readonly policyDigest: string };

interface ConversationSelection {
  readonly conversationIds: readonly string[];
  readonly activeConversationId: string | undefined;
}

interface CollaborationPolicyOperationSummary {
  readonly conversationId: string;
  readonly proposalId: string | undefined;
  readonly policyDigest: string;
  readonly messageId: string;
  readonly cursor: number;
  readonly localBindingChanged: boolean;
}

type CollaborationPolicyEffect = 'allow' | 'deny' | 'require_local_approval';

interface CollaborationPolicyBundleSummary {
  readonly name: string;
  readonly guidance: string | undefined;
  readonly statements: readonly {
    readonly statementId: string;
    readonly effect: CollaborationPolicyEffect;
    readonly action: string;
    readonly resource: string | undefined;
  }[];
  readonly requiredHarnessClaims: readonly string[];
  readonly limits: {
    readonly durationMilliseconds: string | undefined;
    readonly turns: string | undefined;
    readonly tokens: string | undefined;
    readonly concurrentRequests: number | undefined;
  };
}

interface ActiveCollaborationPolicySummary extends CollaborationPolicyBundleSummary {
  readonly policyDigest: string;
  readonly activatedAtUnixMilliseconds: string;
}

interface CollaborationPolicyProposalInspectionSummary extends CollaborationPolicyBundleSummary {
  readonly conversationId: string;
  readonly proposalId: string;
  readonly policyDigest: string;
  readonly replacesPolicyDigest: string | undefined;
  readonly proposerDeviceId: string;
  readonly messageId: string;
  readonly relayCursor: number;
}

interface CollaborationPolicyStatusSummary {
  readonly conversationId: string;
  readonly activePolicy: ActiveCollaborationPolicySummary | undefined;
}

interface ParsedCommand {
  readonly subcommand: string;
  readonly argumentsText: string;
}

/** Parses a bounded, whitespace-separated argument list. */
export function parseCommandArguments(raw: string): string[] {
  return parseBoundedCommandArguments(raw, maxArguments);
}

function parseBoundedCommandArguments(raw: string, argumentLimit: number): string[] {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return [];
  }
  if (trimmed.length > maxArgumentLength * argumentLimit) {
    throw new Error('command arguments are too long');
  }
  const parts = trimmed.split(/\s+/u);
  if (parts.length > argumentLimit) {
    throw new Error(
      `command accepts at most ${argumentLimit === maxArguments ? 'four' : argumentLimit} arguments`,
    );
  }
  for (const part of parts) {
    if (part.length > maxArgumentLength) {
      throw new Error('command argument is too long');
    }
  }
  return parts;
}

const policyHelpLines = [
  '  /konclave policy status                             Show active policy metadata.',
  '  /konclave policy propose [proposal-id] -- <source>  Compile and propose a policy.',
  '  /konclave policy replace <digest> [proposal-id] -- <source>',
  '                                                       Replace the active policy.',
  '  /konclave policy resume <proposal-id>                Resume a committed proposal.',
  '  /konclave policy inspect <proposal-id>               Review a peer proposal.',
  '  /konclave policy accept <proposal-id> <digest>      Accept an exact proposal.',
  '  /konclave policy reject <proposal-id> <digest>      Reject an exact proposal.',
  '  /konclave policy revoke <digest> [message-id]       Revoke the active policy.',
];

const helpLines = [
  'Konclave commands (deterministic; no model inference):',
  '  /konclave help                                      Show this list.',
  '  /konclave output <normal|verbose>                   Set command detail for this session.',
  '  /konclave status                                    Show profile, delivery, and relay state.',
  '  /konclave diagnose [conversation] <message>         Explain body-free local delivery evidence.',
  '  /konclave identity                                  Show this profile device identifier.',
  '  /konclave conversations                             List local conversation identifiers.',
  '  /konclave devices                                   List local trusted-device aliases.',
  '  /konclave device alias <device> <alias>             Bind a local alias to a current member.',
  '  /konclave connect [--copy|--qr]                     Create a compact two-session connection token.',
  '  /konclave connect --short                           Create a six-digit mutually verified connection code.',
  '  /konclave connect <six-digit-code>                  Join a short-code verification attempt.',
  '  /konclave connect <token>                           Join and complete an AccountTrusted connection.',
  '  /konclave connect <konclave://pair/token>           Join from a pairing deep link.',
  '  /konclave connect resume <pairing>                  Resume one interrupted AccountTrusted connection.',
  '  /konclave connect <session-label>                   Connect to a local session listed by /konclave sessions.',
  '  /konclave sessions                                  List discoverable sessions of this installation.',
  '  /konclave offers [accept|decline <offer>]           Show or answer connection offers from local sessions.',
  '  /konclave discover [off|as <label>]                 Show, rename, or opt this session out of discovery.',
  '  /konclave clipboard clear                           Clear a token copied by this session.',
  '  /konclave pair [member|administrator]               Create a full recovery capability.',
  '  /konclave join <capability>                         Redeem a full recovery capability.',
  '  /konclave new                                       Create an empty conversation.',
  '  /konclave new <alias>                               Create and connect a new conversation.',
  '  /konclave service create <requester-device>        Create and select a private directional operator channel.',
  '  /konclave service channels [after-conversation]   Inspect a bounded operator-private channel page.',
  '  /konclave service inbox [conversation] [after-cursor]',
  '                                                       Inspect local unreplied requests; no work permission is granted.',
  '  /konclave repeat <operation>                        Resume one alias-based connection.',
  '  /konclave cancel-repeat <operation>                 Cancel one alias-based connection.',
  '  /konclave pairing <pairing>                         Show authenticated pairing state.',
  '  /konclave verification <attempt>                    Show short-code verification state.',
  '  /konclave verify <attempt> <peer> <sas>             Explicitly confirm displayed short-code values.',
  '  /konclave approve <pairing> [conversation] [role]   Approve a displayed joiner; defaults to selected conversation and member.',
  '  /konclave approve <pairing> <inviter> <conversation> <role>',
  '                                                       Approve displayed inviter fields.',
  '  /konclave sync <pairing>                            Process one pairing progress page.',
  '  /konclave cancel <pairing>                          Cancel an active pairing.',
  '  /konclave cancel-verification <attempt>             Cancel a short-code verification attempt.',
  '  /konclave send [conversation] [message-id] -- <text>',
  '                                                       Send or retry a message.',
  '  /konclave request [conversation] [target-device] [message-id] -- <text>',
  '                                                       Positional group targets require a conversation ID.',
  '  /konclave request [conversation] [message-id] --to <device> -- <text>',
  '                                                       Target a peer in the selected or explicit conversation.',
  '  /konclave reply [conversation] <reply-to> [message-id] -- <text>',
  '                                                       Reply or retry with an explicit ID.',
  '  /konclave messages [conversation] [after-cursor]    Sync and show newest-first history with UTC timestamps.',
  '    --order asc|desc --before-cursor <cursor>          Choose cursor order and a backward page bound.',
  '    --since <RFC3339> --until <RFC3339>                Sender timestamp range [since, until); explicit timezone required.',
  '  /konclave use <conversation>                        Select the implicit conversation.',
  '  /konclave mute [conversation]                       Mute automatic delivery.',
  '  /konclave unmute [conversation]                     Resume automatic delivery.',
  '  /konclave wake [conversation] [requests|all]        Show or set what wakes this session.',
  '                                                       all adds a no-authority notice per message.',
  ...policyHelpLines,
];

/** Redacts anything that is not a bounded identifier before it is rendered. */
function bounded(value: string, limit = 64): string {
  const safe = value.replace(/[^\w.:@/-]/gu, '');
  return safe.length > limit ? `${safe.slice(0, limit)}…` : safe;
}

/**
 * Renders a bounded single-line diagnostic.
 *
 * Words are preserved so a refusal stays readable, while control characters and
 * newlines are removed so no rendered line can forge additional output.
 */
function boundedMessage(value: string, limit = 96): string {
  const safe = value
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();
  return safe.length > limit ? `${safe.slice(0, limit)}…` : safe;
}

function parseCommand(raw: string): ParsedCommand {
  const trimmed = raw.trim();
  if (Buffer.byteLength(trimmed, 'utf8') > maxCommandBytes) {
    throw new Error('command is too long');
  }
  if (trimmed.length === 0) {
    return { subcommand: 'help', argumentsText: '' };
  }
  const separator = trimmed.search(/\s/u);
  if (separator === -1) {
    return { subcommand: trimmed.toLowerCase(), argumentsText: '' };
  }
  return {
    subcommand: trimmed.slice(0, separator).toLowerCase(),
    argumentsText: trimmed.slice(separator).trim(),
  };
}

function requireArgumentCount(
  parts: readonly string[],
  minimum: number,
  maximum: number,
  usage: string,
): void {
  if (parts.length < minimum || parts.length > maximum) {
    throw new Error(`usage: ${usage}`);
  }
}

function requireNoArguments(raw: string, subcommand: string): void {
  if (parseCommandArguments(raw).length !== 0) {
    throw new Error(`${subcommand} accepts no arguments`);
  }
}

function isConversationRole(value: unknown): value is ConversationRole {
  return value === 'administrator' || value === 'member';
}

function parseRole(value: unknown, label = 'role'): ConversationRole {
  if (!isConversationRole(value)) {
    throw new Error(`${label} must be member or administrator`);
  }
  return value;
}

function isPairingLocalRole(value: string): value is PairingLocalRole {
  return value === 'joiner' || value === 'inviter';
}

function isPairingPhase(value: string): value is PairingPhase {
  return pairingPhases.some((phase) => phase === value);
}

function isShortCodeRole(value: string): value is ShortCodeRole {
  return value === 'creator' || value === 'claimant';
}

function isShortCodePhase(value: string): value is ShortCodePhase {
  return shortCodePhases.some((phase) => phase === value);
}

function isRepeatPairingRole(value: string): value is RepeatPairingRole {
  return value === 'initiator' || value === 'responder';
}

function isRepeatPairingPhase(value: string): value is RepeatPairingPhase {
  return repeatPairingPhases.some((phase) => phase === value);
}

function isTrustedDeviceStatus(value: string): value is TrustedDeviceStatus {
  return (
    value === 'active' ||
    value === 'removed' ||
    value === 'root_mismatch' ||
    value === 'unsupported'
  );
}

function requiredString(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): string {
  const value = record[key];
  if (typeof value !== 'string') {
    throw new Error(error);
  }
  return value;
}

function requiredNonnegativeSafeInteger(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): number {
  const value = record[key];
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(error);
  }
  return value;
}

function optionalNonnegativeSafeInteger(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): number | undefined {
  const value = record[key];
  if (value === null || value === undefined) {
    return undefined;
  }
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(error);
  }
  return value;
}

function optionalIdentifier(
  record: Readonly<Record<string, unknown>>,
  key: string,
  characters: number,
  label: string,
): string | undefined {
  const value = record[key];
  if (value === null || value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new Error(`the local service ${label} is malformed`);
  }
  return requireHexIdentifier(value, characters, label);
}

function parsePairingStatus(value: unknown): PairingStatus {
  if (!isRecord(value)) {
    throw new Error('the local service pairing response is malformed');
  }
  const localRole = requiredString(
    value,
    'local_role',
    'the local service pairing role is malformed',
  );
  const phase = requiredString(value, 'phase', 'the local service pairing phase is malformed');
  if (!isPairingLocalRole(localRole)) {
    throw new Error('the local service pairing role is malformed');
  }
  if (!isPairingPhase(phase)) {
    throw new Error('the local service pairing phase is malformed');
  }
  const grantedRole =
    value.granted_role === null || value.granted_role === undefined
      ? undefined
      : parseRole(value.granted_role, 'the local service granted role');

  return {
    pairingId: requireHexIdentifier(
      requiredString(value, 'pairing_id', 'the local service pairing identifier is malformed'),
      pairingIdCharacters,
      'pairing identifier',
    ),
    localRole,
    phase,
    joinerDeviceId: requireHexIdentifier(
      requiredString(value, 'joiner_device_id', 'the local service joiner identity is malformed'),
      deviceIdCharacters,
      'joiner device identifier',
    ),
    requestedRole: parseRole(value.requested_role, 'the local service requested role'),
    inviterDeviceId: optionalIdentifier(
      value,
      'inviter_device_id',
      deviceIdCharacters,
      'inviter device identifier',
    ),
    grantedRole,
    conversationId: optionalIdentifier(
      value,
      'conversation_id',
      conversationIdCharacters,
      'conversation identifier',
    ),
    authorizationDeadlineUnixSeconds: requiredNonnegativeSafeInteger(
      value,
      'authorization_deadline_unix_seconds',
      'the local service pairing authorization deadline is malformed',
    ),
    completionDeadlineUnixSeconds: optionalNonnegativeSafeInteger(
      value,
      'completion_deadline_unix_seconds',
      'the local service pairing completion deadline is malformed',
    ),
  };
}

function parsePairingCapability(value: unknown): {
  readonly pairing: PairingStatus;
  readonly capability: string;
} {
  if (!isRecord(value) || typeof value.capability !== 'string') {
    throw new Error('the local service pairing capability response is malformed');
  }
  if (
    Buffer.byteLength(value.capability, 'utf8') === 0 ||
    Buffer.byteLength(value.capability, 'utf8') > maxCapabilityBytes ||
    !/^[A-Za-z0-9_-]+$/u.test(value.capability)
  ) {
    throw new Error('the local service pairing capability is malformed');
  }
  return {
    pairing: parsePairingStatus(value.pairing),
    capability: value.capability,
  };
}

function parsePairingRendezvous(value: unknown): {
  readonly pairing: PairingStatus;
  readonly token: string;
} {
  if (!isRecord(value) || typeof value.token !== 'string') {
    throw new Error('the local service pairing rendezvous response is malformed');
  }
  let handoff: PairingHandoff;
  try {
    handoff = parsePairingHandoff(value.token);
  } catch {
    throw new Error('the local service pairing rendezvous response is malformed');
  }
  return {
    pairing: parsePairingStatus(value.pairing),
    token: handoff.token,
  };
}

function parseRepeatPairingStatus(value: unknown): RepeatPairingStatus {
  if (!isRecord(value)) {
    throw new Error('the local service repeat-pairing response is malformed');
  }
  const role = requiredString(value, 'role', 'the local service repeat-pairing role is malformed');
  const phase = requiredString(
    value,
    'phase',
    'the local service repeat-pairing phase is malformed',
  );
  if (!isRepeatPairingRole(role) || !isRepeatPairingPhase(phase)) {
    throw new Error('the local service repeat-pairing state is malformed');
  }
  return {
    operationId: requireHexIdentifier(
      requiredString(
        value,
        'operation_id',
        'the local service repeat-pairing operation is malformed',
      ),
      repeatPairingOperationIdCharacters,
      'repeat-pairing operation identifier',
    ),
    role,
    phase,
    peerDeviceId: requireHexIdentifier(
      requiredString(value, 'peer_device_id', 'the local service repeat-pairing peer is malformed'),
      deviceIdCharacters,
      'peer device identifier',
    ),
    conversationId: requireHexIdentifier(
      requiredString(
        value,
        'conversation_id',
        'the local service repeat-pairing conversation is malformed',
      ),
      conversationIdCharacters,
      'conversation identifier',
    ),
    pairingId: optionalIdentifier(value, 'pairing_id', pairingIdCharacters, 'pairing identifier'),
    deadlineUnixSeconds: requiredNonnegativeSafeInteger(
      value,
      'deadline_unix_seconds',
      'the local service repeat-pairing deadline is malformed',
    ),
  };
}

function parseTrustedDeviceAlias(value: string): string {
  if (
    Buffer.byteLength(value, 'utf8') === 0 ||
    Buffer.byteLength(value, 'utf8') > maxTrustedDeviceAliasBytes ||
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(value)
  ) {
    throw new Error(
      'device alias must contain 1-32 lowercase letters, digits, or interior hyphens',
    );
  }
  return value;
}

function parseTrustedDevices(value: unknown): readonly TrustedDevice[] {
  if (!isRecord(value) || !Array.isArray(value.devices) || value.devices.length > 256) {
    throw new Error('the local service trusted-device response is malformed');
  }
  return value.devices.map((device) => {
    if (!isRecord(device)) {
      throw new Error('the local service trusted-device response is malformed');
    }
    const alias = parseTrustedDeviceAlias(
      requiredString(device, 'alias', 'the local service trusted-device alias is malformed'),
    );
    const status = requiredString(
      device,
      'status',
      'the local service trusted-device status is malformed',
    );
    if (!isTrustedDeviceStatus(status)) {
      throw new Error('the local service trusted-device status is malformed');
    }
    return {
      alias,
      deviceId: requireHexIdentifier(
        requiredString(
          device,
          'device_id',
          'the local service trusted-device identity is malformed',
        ),
        deviceIdCharacters,
        'device identifier',
      ),
      status,
    };
  });
}

function parseTrustedDeviceAliasResult(value: unknown): {
  readonly alias: string;
  readonly deviceId: string;
  readonly decision: 'inserted' | 'unchanged' | 'renamed' | 'rebound_stale';
} {
  if (!isRecord(value)) {
    throw new Error('the local service trusted-device alias response is malformed');
  }
  const decision = requiredString(
    value,
    'decision',
    'the local service trusted-device alias decision is malformed',
  );
  if (
    decision !== 'inserted' &&
    decision !== 'unchanged' &&
    decision !== 'renamed' &&
    decision !== 'rebound_stale'
  ) {
    throw new Error('the local service trusted-device alias decision is malformed');
  }
  return {
    alias: parseTrustedDeviceAlias(
      requiredString(value, 'alias', 'the local service trusted-device alias is malformed'),
    ),
    deviceId: requireHexIdentifier(
      requiredString(value, 'device_id', 'the local service trusted-device identity is malformed'),
      deviceIdCharacters,
      'device identifier',
    ),
    decision,
  };
}

function parseShortCodePairingStatus(value: unknown): ShortCodePairingStatus {
  if (
    !isRecord(value) ||
    typeof value.local_confirmed !== 'boolean' ||
    typeof value.peer_confirmed !== 'boolean'
  ) {
    throw new Error('the local service short-code pairing response is malformed');
  }
  const localRole = requiredString(
    value,
    'local_role',
    'the local service short-code role is malformed',
  );
  const phase = requiredString(value, 'phase', 'the local service short-code phase is malformed');
  if (!isShortCodeRole(localRole) || !isShortCodePhase(phase)) {
    throw new Error('the local service short-code state is malformed');
  }
  const sas =
    value.sas === null || value.sas === undefined
      ? undefined
      : requiredShortCode(value.sas, 'short authentication string');
  return {
    attemptId: requireHexIdentifier(
      requiredString(
        value,
        'attempt_id',
        'the local service short-code attempt identifier is malformed',
      ),
      shortCodeAttemptIdCharacters,
      'short-code attempt identifier',
    ),
    localRole,
    phase,
    localDeviceId: requireHexIdentifier(
      requiredString(
        value,
        'local_device_id',
        'the local service short-code local identity is malformed',
      ),
      deviceIdCharacters,
      'local device identifier',
    ),
    peerDeviceId: optionalIdentifier(
      value,
      'peer_device_id',
      deviceIdCharacters,
      'peer device identifier',
    ),
    sas,
    deadlineUnixSeconds: requiredNonnegativeSafeInteger(
      value,
      'deadline_unix_seconds',
      'the local service short-code deadline is malformed',
    ),
    localConfirmed: value.local_confirmed,
    peerConfirmed: value.peer_confirmed,
    pairingId: optionalIdentifier(value, 'pairing_id', pairingIdCharacters, 'pairing identifier'),
  };
}

function parseCreatedShortCodePairing(value: unknown): {
  readonly code: string;
  readonly verification: ShortCodePairingStatus;
} {
  if (!isRecord(value)) {
    throw new Error('the local service short-code creation response is malformed');
  }
  return {
    code: requiredShortCode(value.code, 'pairing code'),
    verification: parseShortCodePairingStatus(value.verification),
  };
}

function parseShortCodePairingSync(value: unknown): {
  readonly verification: ShortCodePairingStatus;
  readonly processedStages: number;
} {
  if (
    !isRecord(value) ||
    typeof value.processed_stages !== 'number' ||
    !Number.isSafeInteger(value.processed_stages) ||
    value.processed_stages < 0
  ) {
    throw new Error('the local service short-code sync response is malformed');
  }
  return {
    verification: parseShortCodePairingStatus(value.verification),
    processedStages: value.processed_stages,
  };
}

function requiredShortCode(value: unknown, label: string): string {
  if (typeof value !== 'string' || !/^[0-9]{6}$/u.test(value)) {
    throw new Error(`the ${label} must contain exactly six decimal digits`);
  }
  return value;
}

function isPairingHandoff(value: string): boolean {
  try {
    parsePairingHandoff(value);
    return true;
  } catch (error: unknown) {
    if (error instanceof PairingHandoffError) {
      return false;
    }
    throw error;
  }
}

function requirePairingHandoff(value: string): PairingHandoff {
  try {
    return parsePairingHandoff(value);
  } catch (error: unknown) {
    if (!(error instanceof PairingHandoffError)) {
      throw error;
    }
    throw new Error(
      'connect requires a 26-character pairing token or konclave://pair/<token> URI; use /konclave join <capability> for a full recovery capability',
      { cause: error },
    );
  }
}

type PairingHandoffMode = 'raw' | 'copy' | 'qr' | 'short';

function pairingHandoffMode(argumentsText: string): PairingHandoffMode | undefined {
  const value = argumentsText.trim().toLowerCase();
  if (value.length === 0) {
    return 'raw';
  }
  if (value === '--copy') {
    return 'copy';
  }
  if (value === '--qr') {
    return 'qr';
  }
  if (value === '--short') {
    return 'short';
  }
  if (value.startsWith('--')) {
    throw new Error('usage: /konclave connect [--copy|--qr|--short]');
  }
  return undefined;
}

function requirePairingCapability(value: string): string {
  const capability = value.trim();
  if (
    Buffer.byteLength(capability, 'utf8') === 0 ||
    Buffer.byteLength(capability, 'utf8') > maxCapabilityBytes ||
    !/^[A-Za-z0-9_-]+$/u.test(capability)
  ) {
    throw new Error('a valid pairing capability is required');
  }
  return capability;
}

function parsePairingSync(value: unknown): {
  readonly pairing: PairingStatus;
  readonly processedRecords: number;
} {
  if (
    !isRecord(value) ||
    typeof value.processed_records !== 'number' ||
    !Number.isSafeInteger(value.processed_records) ||
    value.processed_records < 0
  ) {
    throw new Error('the local service pairing sync response is malformed');
  }
  return {
    pairing: parsePairingStatus(value.pairing),
    processedRecords: value.processed_records,
  };
}

function parseConversation(value: unknown): string {
  if (!isRecord(value)) {
    throw new Error('the local service conversation response is malformed');
  }
  return requireHexIdentifier(
    requiredString(
      value,
      'conversation_id',
      'the local service conversation identifier is malformed',
    ),
    conversationIdCharacters,
    'conversation identifier',
  );
}

function parseSentMessage(value: unknown): {
  readonly conversationId: string;
  readonly messageId: string;
  readonly cursor: number;
} {
  if (
    !isRecord(value) ||
    typeof value.cursor !== 'number' ||
    !Number.isSafeInteger(value.cursor) ||
    value.cursor < 0
  ) {
    throw new Error('the local service sent-message response is malformed');
  }
  return {
    conversationId: parseConversation(value),
    messageId: requireHexIdentifier(
      requiredString(value, 'message_id', 'the local service message identifier is malformed'),
      messageIdCharacters,
      'message identifier',
    ),
    cursor: value.cursor,
  };
}

function parseCollaborationPolicyOperation(value: unknown): CollaborationPolicyOperationSummary {
  if (
    !isRecord(value) ||
    typeof value.local_binding_changed !== 'boolean' ||
    typeof value.cursor !== 'number' ||
    !Number.isSafeInteger(value.cursor) ||
    value.cursor < 1
  ) {
    throw new Error('the local service policy-operation response is malformed');
  }
  return {
    conversationId: requireHexIdentifier(
      requiredString(
        value,
        'conversation_id',
        'the local service policy conversation is malformed',
      ),
      conversationIdCharacters,
      'conversation identifier',
    ),
    proposalId: optionalIdentifier(
      value,
      'proposal_id',
      policyProposalIdCharacters,
      'proposal identifier',
    ),
    policyDigest: requireHexIdentifier(
      requiredString(value, 'policy_digest', 'the local service policy digest is malformed'),
      policyDigestCharacters,
      'policy digest',
    ),
    messageId: requireHexIdentifier(
      requiredString(value, 'message_id', 'the local service policy message is malformed'),
      messageIdCharacters,
      'message identifier',
    ),
    cursor: value.cursor,
    localBindingChanged: value.local_binding_changed,
  };
}

function parseCollaborationPolicyStatus(value: unknown): CollaborationPolicyStatusSummary {
  if (!isRecord(value)) {
    throw new Error('the local service policy-status response is malformed');
  }
  const conversationId = requireHexIdentifier(
    requiredString(value, 'conversation_id', 'the local service policy conversation is malformed'),
    conversationIdCharacters,
    'conversation identifier',
  );
  if (value.active_policy === null || value.active_policy === undefined) {
    return { conversationId, activePolicy: undefined };
  }
  if (!isRecord(value.active_policy)) {
    throw new Error('the local service active-policy response is malformed');
  }
  const active = value.active_policy;
  const bundle = parseCollaborationPolicyBundleSummary(active, 'guidance');
  return {
    conversationId,
    activePolicy: {
      ...bundle,
      policyDigest: requireHexIdentifier(
        requiredString(
          active,
          'policy_digest',
          'the local service active-policy digest is malformed',
        ),
        policyDigestCharacters,
        'policy digest',
      ),
      activatedAtUnixMilliseconds: requiredDecimalU64(
        active,
        'activated_at_unix_milliseconds',
        'the local service policy activation time is malformed',
      ),
    },
  };
}

function parseCollaborationPolicyProposalInspection(
  value: unknown,
): CollaborationPolicyProposalInspectionSummary {
  if (!isRecord(value)) {
    throw new Error('the local service policy-proposal inspection is malformed');
  }
  return {
    ...parseCollaborationPolicyBundleSummary(value, 'untrusted_guidance'),
    conversationId: requireHexIdentifier(
      requiredString(value, 'conversation_id', 'the inspected conversation is malformed'),
      conversationIdCharacters,
      'conversation identifier',
    ),
    proposalId: requireHexIdentifier(
      requiredString(value, 'proposal_id', 'the inspected proposal is malformed'),
      policyProposalIdCharacters,
      'proposal identifier',
    ),
    policyDigest: requireHexIdentifier(
      requiredString(value, 'policy_digest', 'the inspected policy digest is malformed'),
      policyDigestCharacters,
      'policy digest',
    ),
    replacesPolicyDigest: optionalIdentifier(
      value,
      'replaces_policy_digest',
      policyDigestCharacters,
      'replacement policy digest',
    ),
    proposerDeviceId: requireHexIdentifier(
      requiredString(value, 'proposer_device_id', 'the inspected proposer is malformed'),
      deviceIdCharacters,
      'proposer device identifier',
    ),
    messageId: requireHexIdentifier(
      requiredString(value, 'message_id', 'the inspected proposal message is malformed'),
      messageIdCharacters,
      'message identifier',
    ),
    relayCursor: requiredNonnegativeSafeInteger(
      value,
      'relay_cursor',
      'the inspected proposal cursor is malformed',
    ),
  };
}

function parseCollaborationPolicyBundleSummary(
  active: Readonly<Record<string, unknown>>,
  guidanceKey: 'guidance' | 'untrusted_guidance',
): CollaborationPolicyBundleSummary {
  if (
    !Array.isArray(active.statements) ||
    active.statements.length > 256 ||
    !Array.isArray(active.required_harness_claims) ||
    active.required_harness_claims.length > 64 ||
    !isRecord(active.limits)
  ) {
    throw new Error('the local service active-policy response is malformed');
  }
  const statements = active.statements.map((statement) => {
    if (
      !isRecord(statement) ||
      !['allow', 'deny', 'require_local_approval'].includes(String(statement.effect))
    ) {
      throw new Error('the local service policy statement is malformed');
    }
    const resource =
      statement.resource === null || statement.resource === undefined
        ? undefined
        : requiredBoundedString(
            statement,
            'resource',
            256,
            'the local service policy resource is malformed',
          );
    return {
      statementId: requiredBoundedString(
        statement,
        'statement_id',
        128,
        'the local service policy statement identifier is malformed',
      ),
      effect: statement.effect as CollaborationPolicyEffect,
      action: requiredBoundedString(
        statement,
        'action',
        256,
        'the local service policy action is malformed',
      ),
      resource,
    };
  });
  if (
    !active.required_harness_claims.every(
      (claim) => typeof claim === 'string' && Buffer.byteLength(claim, 'utf8') <= 256,
    )
  ) {
    throw new Error('the local service policy harness claims are malformed');
  }
  return {
    name: requiredBoundedString(active, 'name', 128, 'the local service policy name is malformed'),
    guidance:
      active[guidanceKey] === null || active[guidanceKey] === undefined
        ? undefined
        : requiredBoundedString(
            active,
            guidanceKey,
            32 * 1024,
            'the local service policy guidance is malformed',
          ),
    statements,
    requiredHarnessClaims: active.required_harness_claims,
    limits: {
      durationMilliseconds: optionalPositiveDecimalU64(
        active.limits,
        'duration_milliseconds',
        'the local service policy duration limit is malformed',
      ),
      turns: optionalPositiveDecimalU64(
        active.limits,
        'turns',
        'the local service policy turn limit is malformed',
      ),
      tokens: optionalPositiveDecimalU64(
        active.limits,
        'tokens',
        'the local service policy token limit is malformed',
      ),
      concurrentRequests: optionalPositiveSafeInteger(
        active.limits,
        'concurrent_requests',
        'the local service policy concurrency limit is malformed',
      ),
    },
  };
}

function requiredBoundedString(
  record: Readonly<Record<string, unknown>>,
  key: string,
  maximumBytes: number,
  error: string,
): string {
  const value = requiredString(record, key, error);
  if (Buffer.byteLength(value, 'utf8') === 0 || Buffer.byteLength(value, 'utf8') > maximumBytes) {
    throw new Error(error);
  }
  return value;
}

function requiredDecimalU64(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): string {
  const value = record[key];
  if (
    typeof value !== 'string' ||
    value.length > 20 ||
    !/^(0|[1-9][0-9]*)$/u.test(value) ||
    BigInt(value) > uint64Maximum
  ) {
    throw new Error(error);
  }
  return value;
}

function optionalPositiveDecimalU64(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): string | undefined {
  const value = record[key];
  if (value === null || value === undefined) {
    return undefined;
  }
  const parsed = requiredDecimalU64(record, key, error);
  if (parsed === '0') {
    throw new Error(error);
  }
  return parsed;
}

function optionalPositiveSafeInteger(
  record: Readonly<Record<string, unknown>>,
  key: string,
  error: string,
): number | undefined {
  const value = optionalNonnegativeSafeInteger(record, key, error);
  if (value === 0) {
    throw new Error(error);
  }
  return value;
}

function parseRequestServiceChannels(value: unknown): {
  readonly channels: readonly {
    readonly conversationId: string;
    readonly operatorDeviceId: string;
    readonly requesterDeviceId: string;
    readonly requesterEnrolled: boolean;
  }[];
  readonly nextAfter: string | undefined;
} {
  if (!isRecord(value) || !Array.isArray(value.channels) || value.channels.length > 10) {
    throw new Error('the local service channel page is malformed');
  }
  const channels = value.channels.map((channel) => {
    if (!isRecord(channel) || typeof channel.requester_enrolled !== 'boolean') {
      throw new Error('the local service channel descriptor is malformed');
    }
    const operator = requireHexIdentifier(
      channel.operator_device_id,
      deviceIdCharacters,
      'operator device',
    );
    const requester = requireHexIdentifier(
      channel.requester_device_id,
      deviceIdCharacters,
      'requester device',
    );
    if (operator === requester) {
      throw new Error('the local service channel endpoints are identical');
    }
    return {
      conversationId: requireHexIdentifier(
        channel.conversation_id,
        conversationIdCharacters,
        'conversation',
      ),
      operatorDeviceId: operator,
      requesterDeviceId: requester,
      requesterEnrolled: channel.requester_enrolled,
    };
  });
  return {
    channels,
    nextAfter:
      value.next_after_conversation_id === undefined || value.next_after_conversation_id === null
        ? undefined
        : requireHexIdentifier(
            value.next_after_conversation_id,
            conversationIdCharacters,
            'channel continuation',
          ),
  };
}

function parseMessageList(value: unknown): {
  readonly messages: readonly MessageSummary[];
  readonly hasMore: boolean;
  readonly nextCursor: number | undefined;
} {
  if (
    !isRecord(value) ||
    !Array.isArray(value.messages) ||
    value.messages.length > 100 ||
    typeof value.has_more !== 'boolean'
  ) {
    throw new Error('the local service message-list response is malformed');
  }

  const messages = value.messages.map((message): MessageSummary => {
    if (
      !isRecord(message) ||
      typeof message.cursor !== 'number' ||
      !Number.isSafeInteger(message.cursor) ||
      message.cursor < 0 ||
      typeof message.sent_at_unix_milliseconds !== 'number' ||
      !Number.isInteger(message.sent_at_unix_milliseconds) ||
      message.sent_at_unix_milliseconds < 0 ||
      (message.direction !== 'inbound' && message.direction !== 'outbound') ||
      typeof message.duplicate !== 'boolean'
    ) {
      throw new Error('the local service message-list response is malformed');
    }
    return {
      messageId: requireHexIdentifier(
        requiredString(message, 'message_id', 'the local service message identifier is malformed'),
        messageIdCharacters,
        'message identifier',
      ),
      senderDeviceId: requireHexIdentifier(
        requiredString(
          message,
          'sender_device_id',
          'the local service sender identity is malformed',
        ),
        deviceIdCharacters,
        'sender device identifier',
      ),
      cursor: message.cursor,
      sentAtUnixMilliseconds: message.sent_at_unix_milliseconds,
      direction: message.direction,
      content: parseMessageContent(message),
      duplicate: message.duplicate,
    };
  });
  return {
    messages,
    hasMore: value.has_more,
    nextCursor: optionalNonnegativeSafeInteger(
      value,
      'next_cursor',
      'the local service history continuation is malformed',
    ),
  };
}

function parseMessageContent(message: Record<string, unknown>): MessageContentSummary {
  switch (message.content_type) {
    case 'request_delivery_outcome':
      if (!isRequestDeliveryOutcome(message.outcome)) {
        throw new Error('the local service message-list response is malformed');
      }
      return {
        kind: 'request-delivery-outcome',
        requestMessageId: requireHexIdentifier(
          message.reply_to_message_id,
          messageIdCharacters,
          'request delivery reply identifier',
        ),
        outcome: message.outcome,
      };
    case undefined:
    case 'text':
      if (typeof message.text !== 'string') {
        throw new Error('the local service message-list response is malformed');
      }
      return { kind: 'text', text: message.text };
    case 'directed_request':
      if (typeof message.text !== 'string') {
        throw new Error('the local service message-list response is malformed');
      }
      return {
        kind: 'directed-request',
        targetDeviceId: requireHexIdentifier(
          requiredString(
            message,
            'target_device_id',
            'the local service directed-request target is malformed',
          ),
          deviceIdCharacters,
          'directed-request target device identifier',
        ),
        text: message.text,
      };
    case 'collaboration_policy_proposal':
      return {
        kind: 'collaboration-policy-proposal',
        proposalId: policyIdentifier(message.proposal_id, policyProposalIdCharacters, 'proposal'),
        policyDigest: policyIdentifier(
          message.policy_digest,
          policyDigestCharacters,
          'policy digest',
        ),
        replacesPolicyDigest:
          message.replaces_policy_digest === null
            ? undefined
            : policyIdentifier(
                message.replaces_policy_digest,
                policyDigestCharacters,
                'replacement policy digest',
              ),
      };
    case 'collaboration_policy_response': {
      if (message.outcome !== 'accepted' && message.outcome !== 'rejected') {
        throw new Error('the local service message-list response is malformed');
      }
      return {
        kind: 'collaboration-policy-response',
        proposalId: policyIdentifier(message.proposal_id, policyProposalIdCharacters, 'proposal'),
        policyDigest: policyIdentifier(
          message.policy_digest,
          policyDigestCharacters,
          'policy digest',
        ),
        outcome: message.outcome,
      };
    }
    case 'collaboration_policy_revocation':
      return {
        kind: 'collaboration-policy-revocation',
        policyDigest: policyIdentifier(
          message.policy_digest,
          policyDigestCharacters,
          'policy digest',
        ),
      };
    default:
      throw new Error('the local service message-list response is malformed');
  }
}

function policyIdentifier(value: unknown, length: number, label: string): string {
  if (typeof value !== 'string') {
    throw new Error('the local service message-list response is malformed');
  }
  return requireHexIdentifier(value, length, label);
}

function parseDelimitedMessage(
  raw: string,
  minimumIdentifiers: number,
  maximumIdentifiers: number,
  usage: string,
): { readonly identifiers: readonly string[]; readonly text: string } {
  const separator = /(?:^|\s+)--\s+/u.exec(raw);
  if (!separator) {
    throw new Error(`usage: ${usage}`);
  }
  const identifiers = parseCommandArguments(raw.slice(0, separator.index));
  requireArgumentCount(identifiers, minimumIdentifiers, maximumIdentifiers, usage);
  const text = raw.slice(separator.index + separator[0].length).trim();
  if (text.length === 0 || Buffer.byteLength(text, 'utf8') > maxMessageBytes) {
    throw new Error(`message text must contain 1-${maxMessageBytes} UTF-8 bytes`);
  }
  return { identifiers, text };
}

function parseDirectedRequestArguments(
  raw: string,
  usage: string,
): {
  readonly identifiers: readonly string[];
  readonly text: string;
  readonly targetDeviceId: string | undefined;
} {
  const parsed = parseDelimitedMessage(raw, 0, 5, usage);
  const identifiers: string[] = [];
  let targetDeviceId: string | undefined;
  let expectingTarget = false;
  for (const identifier of parsed.identifiers) {
    if (expectingTarget) {
      targetDeviceId = requireHexIdentifier(
        identifier,
        deviceIdCharacters,
        'target device identifier',
      );
      expectingTarget = false;
    } else if (identifier === '--to') {
      if (targetDeviceId !== undefined) {
        throw new Error('--to may be supplied only once');
      }
      expectingTarget = true;
    } else {
      if (identifier.startsWith('-')) {
        throw new Error(`unknown request option; usage: ${usage}`);
      }
      identifiers.push(identifier);
    }
  }
  if (expectingTarget) {
    throw new Error('--to requires a target device identifier');
  }
  requireArgumentCount(identifiers, 0, 3, usage);
  return { identifiers, text: parsed.text, targetDeviceId };
}

function messageRequestId(messageId: string): Buffer {
  return createHash('sha256')
    .update(commandMessageRequestDomain)
    .update(Buffer.from(messageId, 'hex'))
    .digest()
    .subarray(0, 16);
}

function policyRequestId(operation: string, conversationId: string, identifier: string): Buffer {
  return createHash('sha256')
    .update(commandPolicyRequestDomain)
    .update(operation)
    .update('\0')
    .update(Buffer.from(conversationId, 'hex'))
    .update(Buffer.from(identifier, 'hex'))
    .digest()
    .subarray(0, 16);
}

function parsePolicySourceArguments(
  raw: string,
  minimumIdentifiers: number,
  maximumIdentifiers: number,
  usage: string,
): { readonly identifiers: readonly string[]; readonly sourcePath: string } {
  const separator = /(?:^|\s+)--\s+/u.exec(raw);
  if (!separator) {
    throw new Error(`usage: ${usage}`);
  }
  const identifiers = parseCommandArguments(raw.slice(0, separator.index));
  requireArgumentCount(identifiers, minimumIdentifiers, maximumIdentifiers, usage);
  const sourcePath = raw.slice(separator.index + separator[0].length).trim();
  const sourcePathBytes = Buffer.byteLength(sourcePath, 'utf8');
  if (
    sourcePathBytes === 0 ||
    sourcePathBytes > maxPolicySourcePathBytes ||
    /[\p{Cc}\p{Cf}]/u.test(sourcePath)
  ) {
    throw new Error(`policy source path must contain 1-${maxPolicySourcePathBytes} UTF-8 bytes`);
  }
  return { identifiers, sourcePath };
}

/**
 * Reads one physical UTF-8 policy source confined beneath an explicit workspace.
 *
 * @throws When the path is absolute, escapes through traversal or links, is not a
 * regular file, exceeds the source bound, or is not valid UTF-8.
 */
export async function readBoundedPolicySource(
  sourcePath: string,
  options: PolicySourceReadOptions = {},
): Promise<string> {
  if (isAbsolute(sourcePath)) {
    throw new Error('policy source path must be relative to the current workspace');
  }
  const root = await realpath(options.workspace ?? process.cwd());
  const requestedPath = resolve(root, sourcePath);
  const candidate = await confinedRealPath(root, requestedPath);
  const initialMetadata = await stat(candidate, { bigint: true });
  requirePolicySourceMetadata(initialMetadata);
  await options.afterInitialIdentity?.();
  const handle = await open(candidate, 'r');
  try {
    const openedMetadata = await handle.stat({ bigint: true });
    requirePolicySourceMetadata(openedMetadata);
    requireSamePolicySource(initialMetadata, openedMetadata);
    const bytes = Buffer.allocUnsafe(maxPolicySourceBytes + 1);
    let length = 0;
    while (length < bytes.length) {
      const read = await handle.read(bytes, length, bytes.length - length, length);
      if (read.bytesRead === 0) {
        break;
      }
      length += read.bytesRead;
    }
    if (length > maxPolicySourceBytes) {
      throw new Error(`policy source exceeds ${maxPolicySourceBytes} bytes`);
    }
    const completedMetadata = await handle.stat({ bigint: true });
    requireSamePolicySource(openedMetadata, completedMetadata);
    const finalCandidate = await confinedRealPath(root, requestedPath);
    if (finalCandidate !== candidate) {
      throw new Error('policy source changed while it was being read');
    }
    const finalMetadata = await stat(finalCandidate, { bigint: true });
    requireSamePolicySource(completedMetadata, finalMetadata);
    try {
      return requireBoundedPolicySource(
        new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length)),
      );
    } catch {
      throw new Error('policy source must be valid UTF-8');
    }
  } finally {
    await handle.close();
  }
}

async function confinedRealPath(root: string, requestedPath: string): Promise<string> {
  const candidate = await realpath(requestedPath);
  const relativePath = relative(root, candidate);
  if (
    relativePath.length === 0 ||
    relativePath === '..' ||
    relativePath.startsWith(`..${sep}`) ||
    isAbsolute(relativePath)
  ) {
    throw new Error('policy source path resolves outside the current workspace');
  }
  return candidate;
}

function requirePolicySourceMetadata(metadata: BigIntStats): void {
  if (!metadata.isFile()) {
    throw new Error('policy source must be a regular file');
  }
  if (metadata.size > BigInt(maxPolicySourceBytes)) {
    throw new Error(`policy source exceeds ${maxPolicySourceBytes} bytes`);
  }
}

function requireSamePolicySource(expected: BigIntStats, actual: BigIntStats): void {
  if (
    expected.dev !== actual.dev ||
    expected.ino !== actual.ino ||
    expected.size !== actual.size ||
    expected.mtimeNs !== actual.mtimeNs ||
    expected.ctimeNs !== actual.ctimeNs
  ) {
    throw new Error('policy source changed while it was being read');
  }
}

function requireBoundedPolicySource(source: string): string {
  if (Buffer.byteLength(source, 'utf8') > maxPolicySourceBytes) {
    throw new Error(`policy source exceeds ${maxPolicySourceBytes} bytes`);
  }
  return source;
}

function formatPolicyLimit(value: string | number | undefined): string {
  return value === undefined ? 'unlimited' : String(value);
}

function defaultSleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
}

async function requireAccountTrusted(client: LocalServiceClient): Promise<void> {
  const status = parseServiceStatus(await client.request(serviceOperations.status, {}));
  if (!status.relayConfigured) {
    throw new Error('connect requires a configured relay; run /konclave status');
  }
  if (
    status.authorizationPolicy !== 'AccountTrusted' ||
    status.authorizationProvider !== 'AccountTrusted' ||
    !status.authorizationEvidence.includes('account_trusted')
  ) {
    throw new Error('connect requires the AccountTrusted authorization policy');
  }
}

function pairingDeadlineMilliseconds(status: PairingStatus): number {
  const seconds = status.completionDeadlineUnixSeconds ?? status.authorizationDeadlineUnixSeconds;
  if (seconds > Math.floor(Number.MAX_SAFE_INTEGER / 1_000)) {
    throw new Error('the local service pairing deadline exceeds the supported range');
  }
  return seconds * 1_000;
}

function remainingPairingRequestMilliseconds(
  status: PairingStatus,
  commandDeadline: number,
  nowUnixMilliseconds: () => number,
): number {
  const remaining =
    Math.min(commandDeadline, pairingDeadlineMilliseconds(status)) - nowUnixMilliseconds();
  if (remaining <= 0) {
    throw new ConnectTimeoutError(`connect timed out for pairing ${status.pairingId}`);
  }
  return Math.min(remaining, 30_000);
}

function formatRemainingPairingTime(milliseconds: number): string {
  const totalSeconds = Math.max(0, Math.ceil(milliseconds / 1_000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return minutes === 0 ? `${seconds}s` : `${minutes}m ${seconds.toString().padStart(2, '0')}s`;
}

function connectPhaseMessage(status: PairingStatus): string {
  switch (status.phase) {
    case 'joiner_awaiting_invitation':
      return 'waiting for the other session to redeem the token';
    case 'joiner_awaiting_inviter_authorization':
      return 'authorizing the authenticated inviter';
    case 'joiner_awaiting_welcome':
      return 'waiting for the inviter to publish the encrypted Welcome';
    case 'inviter_awaiting_authorization':
      return 'authorizing the requesting device';
    case 'inviter_awaiting_join_proof':
      return 'waiting for the other session to publish its join proof';
    case 'inviter_awaiting_completion':
      return 'waiting for the other session to accept the encrypted Welcome';
    case 'compensating':
      return 'restoring membership after cancellation';
    case 'completed':
      return 'connected';
    case 'cancelled':
      return 'cancelled';
  }
}

async function renderConnectProgress(
  presentation: CommandPresentation,
  status: PairingStatus,
  nowUnixMilliseconds: () => number,
): Promise<void> {
  const remaining = pairingDeadlineMilliseconds(status) - nowUnixMilliseconds();
  await presentation.detail(`connect phase: ${status.phase}`);
  await presentation.write(
    `connect: ${connectPhaseMessage(status)}; ${formatRemainingPairingTime(remaining)} remaining`,
    { ephemeral: true },
  );
}

function defaultTerminalColumns(): number | undefined {
  return process.stderr.columns;
}

function defaultTerminalInteractive(): boolean {
  return process.stderr.isTTY === true;
}

function formatPairingExpiry(unixSeconds: number): string {
  const maximumDateSeconds = 8_640_000_000_000;
  if (
    unixSeconds <= Math.floor(Number.MAX_SAFE_INTEGER / 1_000) &&
    unixSeconds <= maximumDateSeconds
  ) {
    return `${new Date(unixSeconds * 1_000).toISOString()} (Unix second ${unixSeconds})`;
  }
  return `Unix second ${unixSeconds}`;
}

async function renderPairingHandoff(
  presentation: CommandPresentation,
  handoff: PairingHandoff,
  status: PairingStatus,
  mode: PairingHandoffMode,
  clipboard: PairingClipboard,
  terminalColumns: () => number | undefined,
  terminalInteractive: () => boolean,
): Promise<ClipboardWriteReceipt | undefined> {
  await presentation.write(
    `pairing token: one-time bearer secret; expires ${formatPairingExpiry(status.authorizationDeadlineUnixSeconds)}`,
  );
  if (mode === 'copy') {
    const outcome = await clipboard
      .writeToken(handoff.token)
      .catch(() => ({ copied: false, providers: [] }));
    if (outcome.copied) {
      await presentation.write(
        `pairing token copied (${pairingRendezvousTokenCharacters} characters); token not echoed; clear with /konclave clipboard clear`,
      );
      return outcome;
    }
    await presentation.write(
      outcome.providers.length > 0
        ? 'clipboard copy could not be confirmed; use the raw token below and clear with /konclave clipboard clear'
        : 'clipboard unavailable; use the raw token below',
    );
    await presentation.write(handoff.token, { ephemeral: true });
    return outcome.providers.length > 0 ? outcome : undefined;
  }
  if (mode === 'qr') {
    let qr;
    try {
      qr = renderPairingQr(handoff.uri);
    } catch {
      qr = undefined;
    }
    const columns = terminalColumns();
    if (
      qr === undefined ||
      !terminalInteractive() ||
      columns === undefined ||
      columns < qr.columns
    ) {
      await presentation.write('QR unavailable for this terminal; use the raw token below');
      await presentation.write(handoff.token, { ephemeral: true });
      return undefined;
    }
    await presentation.write(
      'QR code: scan the Konclave pairing URI; accessible raw token follows',
    );
    for (const line of qr.lines) {
      await presentation.write(line, { ephemeral: true });
    }
    await presentation.write(
      `accessible pairing token (${pairingRendezvousTokenCharacters} characters):`,
    );
    await presentation.write(handoff.token, { ephemeral: true });
    return undefined;
  }
  await presentation.write('raw pairing token:');
  await presentation.write(handoff.token, { ephemeral: true });
  return undefined;
}

async function completeAccountTrustedPairing(
  client: LocalServiceClient,
  initialStatus: PairingStatus,
  presentation: CommandPresentation,
  commandDeadline: number,
  nowUnixMilliseconds: () => number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<PairingStatus> {
  let status = initialStatus;
  let nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;

  try {
    await renderConnectProgress(presentation, status, nowUnixMilliseconds);
    for (let iteration = 0; iteration < maxConnectIterations; iteration += 1) {
      if (status.phase === 'completed') {
        return status;
      }
      if (status.phase === 'cancelled') {
        throw new Error('pairing was cancelled before connection completed');
      }
      if (status.localRole === 'inviter' && status.phase === 'inviter_awaiting_authorization') {
        if (status.requestedRole !== 'member') {
          throw new Error('connect accepts only member pairing requests');
        }
        const deadlineMs = remainingPairingRequestMilliseconds(
          status,
          commandDeadline,
          nowUnixMilliseconds,
        );
        const conversationId = parseConversation(await client.request('create_conversation', {}));
        status = parsePairingStatus(
          await client.request(
            'authorize_pairing_joiner',
            {
              pairing_id: status.pairingId,
              conversation_id: conversationId,
              granted_role: 'member',
            },
            {
              deadlineMs,
            },
          ),
        );
        await renderConnectProgress(presentation, status, nowUnixMilliseconds);
        nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
        continue;
      }
      if (
        status.localRole === 'joiner' &&
        status.phase === 'joiner_awaiting_inviter_authorization'
      ) {
        if (!status.inviterDeviceId || !status.conversationId || status.grantedRole !== 'member') {
          throw new Error('the AccountTrusted pairing authorization is malformed');
        }
        const previousPhase = status.phase;
        status = parsePairingStatus(
          await client.request(
            'authorize_pairing_inviter',
            {
              pairing_id: status.pairingId,
              inviter_device_id: status.inviterDeviceId,
              conversation_id: status.conversationId,
              granted_role: status.grantedRole,
            },
            {
              deadlineMs: remainingPairingRequestMilliseconds(
                status,
                commandDeadline,
                nowUnixMilliseconds,
              ),
            },
          ),
        );
        if (status.phase !== previousPhase) {
          await renderConnectProgress(presentation, status, nowUnixMilliseconds);
          nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
        }
        continue;
      }
      const previousPhase = status.phase;
      const synced = parsePairingSync(
        await client.request(
          'sync_pairing',
          { pairing_id: status.pairingId },
          {
            deadlineMs: remainingPairingRequestMilliseconds(
              status,
              commandDeadline,
              nowUnixMilliseconds,
            ),
          },
        ),
      );
      if (synced.pairing.pairingId !== status.pairingId) {
        throw new Error('the local service pairing sync identity is malformed');
      }
      status = synced.pairing;
      if (status.phase !== previousPhase) {
        await renderConnectProgress(presentation, status, nowUnixMilliseconds);
        nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
      } else {
        if (nowUnixMilliseconds() >= nextProgressAt) {
          await renderConnectProgress(presentation, status, nowUnixMilliseconds);
          nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
        }
        await sleep(connectPollMilliseconds);
      }
    }

    throw new ConnectTimeoutError(
      `connect exceeded its progress limit for pairing ${status.pairingId}`,
    );
  } catch (error) {
    if (
      error instanceof ConnectTimeoutError &&
      status.phase !== 'completed' &&
      status.phase !== 'cancelled'
    ) {
      try {
        const cancelled = parsePairingStatus(
          await client.request(
            'cancel_pairing',
            { pairing_id: status.pairingId },
            { deadlineMs: 30_000 },
          ),
        );
        if (cancelled.pairingId !== status.pairingId) {
          throw new Error('the local service pairing cancellation identity is malformed', {
            cause: error,
          });
        }
        status = cancelled;
        await renderConnectProgress(presentation, status, nowUnixMilliseconds);
        if (status.phase === 'completed') {
          return status;
        }
      } catch (cancellationError) {
        await presentation.write(`status: /konclave pairing ${status.pairingId}`);
        await presentation.write(`cancel: /konclave cancel ${status.pairingId}`);
        throw new Error(`${error.message}; automatic pairing cancellation failed`, {
          cause: cancellationError,
        });
      }
    }
    await presentation.write(`status: /konclave pairing ${status.pairingId}`);
    if (status.phase === 'cancelled') {
      await presentation.write('next: run /konclave connect to start a new pairing');
    } else if (status.phase === 'compensating') {
      await presentation.write(`cancel: /konclave cancel ${status.pairingId}`);
    } else {
      await presentation.write(`resume: /konclave connect resume ${status.pairingId}`);
      await presentation.write(`cancel: /konclave cancel ${status.pairingId}`);
    }
    throw error;
  }
}

async function requireSingleConversation(client: LocalServiceClient): Promise<string> {
  const selection = conversations(await client.request('list_conversations', {}));
  if (selection.activeConversationId) {
    return selection.activeConversationId;
  }
  if (selection.conversationIds.length === 0) {
    throw new Error('no conversation is available; run /konclave connect first');
  }
  throw new Error(
    'no active conversation is selected; run /konclave conversations, then /konclave use <conversation>',
  );
}

async function resolveConversationArguments(
  client: LocalServiceClient,
  identifiers: readonly string[],
  minimumRemaining: number,
  maximumRemaining: number,
  usage: string,
): Promise<{
  conversationId: string;
  remainingIdentifiers: readonly string[];
  explicitlySelectedConversation: boolean;
}> {
  const explicitlySelectedConversation =
    identifiers.length > maximumRemaining || identifiers[0]?.length === conversationIdCharacters;
  const remainingIdentifiers = explicitlySelectedConversation ? identifiers.slice(1) : identifiers;
  requireArgumentCount(remainingIdentifiers, minimumRemaining, maximumRemaining, usage);
  const conversationId = explicitlySelectedConversation
    ? requireHexIdentifier(identifiers[0], conversationIdCharacters, 'conversation identifier')
    : await requireSingleConversation(client);
  return { conversationId, remainingIdentifiers, explicitlySelectedConversation };
}

function parseCursor(value: string | undefined, label = 'after-cursor'): number {
  if (!value || !/^(0|[1-9][0-9]*)$/u.test(value)) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  const cursor = Number(value);
  if (!Number.isSafeInteger(cursor)) {
    throw new Error(`${label} exceeds the supported integer range`);
  }
  return cursor;
}

function parseHistoryInstant(value: string, label: string): HistoryInstant {
  const match =
    /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?([Zz]|[+-][0-9]{2}:[0-9]{2})$/u.exec(
      value,
    );
  if (!match || !match[8]) {
    throw new Error(`${label} must be a representable RFC 3339 instant with an explicit timezone`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fraction = match[7] ?? '';
  const milliseconds = Number(fraction.slice(0, 3).padEnd(3, '0'));
  const zone = match[8];
  const offsetHours = zone.length === 1 ? 0 : Number(zone.slice(1, 3));
  const offsetMinutes = zone.length === 1 ? 0 : Number(zone.slice(4, 6));
  const local = new Date(0);
  local.setUTCFullYear(year, month - 1, day);
  local.setUTCHours(hour, minute, second, milliseconds);
  if (
    local.getUTCFullYear() !== year ||
    local.getUTCMonth() !== month - 1 ||
    local.getUTCDate() !== day ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    offsetHours > 23 ||
    offsetMinutes > 59
  ) {
    throw new Error(`${label} contains an invalid calendar date, time, offset, or leap second`);
  }
  const offset = (offsetHours * 60 + offsetMinutes) * (zone[0] === '-' ? -1 : 1);
  const floorTimestamp = local.getTime() - offset * 60_000;
  // Integer message timestamps require ceiling both half-open filter bounds.
  const unixMilliseconds = floorTimestamp + (/[1-9]/u.test(fraction.slice(3)) ? 1 : 0);
  const normalized = new Date(unixMilliseconds);
  const floorDate = new Date(floorTimestamp);
  if (
    !Number.isSafeInteger(unixMilliseconds) ||
    normalized.getUTCFullYear() < 0 ||
    normalized.getUTCFullYear() > 9999 ||
    floorDate.getUTCFullYear() < 0 ||
    floorDate.getUTCFullYear() > 9999
  ) {
    throw new Error(`${label} cannot be normalized to a four-digit UTC year`);
  }
  return {
    unixMilliseconds,
    utc: normalized.toISOString(),
    chronologicalKey: `${floorDate.toISOString().slice(0, 19)}.${fraction.replace(/0+$/u, '') || '0'}`,
  };
}

function parseHistoryArguments(raw: string): HistoryArguments {
  const parts = parseBoundedCommandArguments(raw, 10);
  const identifiers: string[] = [];
  const seen = new Set<string>();
  let order: 'asc' | 'desc' = 'desc';
  let beforeCursor: number | undefined;
  let since: HistoryInstant | undefined;
  let until: HistoryInstant | undefined;
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part === undefined) {
      throw new Error('history argument is missing');
    }
    if (!part.startsWith('-')) {
      identifiers.push(part);
      continue;
    }
    if (!['--order', '--before-cursor', '--since', '--until'].includes(part)) {
      throw new Error('unknown history option');
    }
    if (seen.has(part)) {
      throw new Error('history options cannot be repeated');
    }
    seen.add(part);
    const value = parts[index + 1];
    if (value === undefined || value.startsWith('--')) {
      throw new Error('history option is missing its value');
    }
    index += 1;
    switch (part) {
      case '--order':
        if (value !== 'asc' && value !== 'desc') {
          throw new Error('history order must be asc or desc');
        }
        order = value;
        break;
      case '--before-cursor':
        beforeCursor = parseCursor(value, 'before-cursor');
        break;
      case '--since':
        since = parseHistoryInstant(value, '--since');
        break;
      case '--until':
        until = parseHistoryInstant(value, '--until');
        break;
    }
  }
  if (since && until && since.chronologicalKey > until.chronologicalKey) {
    throw new Error('history timestamp range is reversed');
  }
  return { identifiers, order, beforeCursor, since, until };
}

function displayMessageTimestamp(timestamp: number): string {
  if (!Number.isSafeInteger(timestamp) || timestamp > 8_640_000_000_000_000) {
    return '[timestamp unavailable: sender value is outside the supported UTC range]';
  }
  return new Date(timestamp).toISOString();
}

function displayText(value: string): string {
  const safe = value.replace(/[\p{Cf}\p{Zl}\p{Zp}]/gu, '\uFFFD');
  const characters = Array.from(safe);
  const boundedText =
    characters.length > maxDisplayedMessageCharacters
      ? `${characters.slice(0, maxDisplayedMessageCharacters).join('')}…`
      : safe;
  return JSON.stringify(boundedText);
}

function displayCompleteText(value: string): string[] {
  const safe = value.replace(/[\p{Cf}\p{Zl}\p{Zp}]/gu, '\uFFFD');
  const characters = Array.from(safe);
  const chunks: string[] = [];
  for (let offset = 0; offset < characters.length; offset += maxDisplayedMessageCharacters) {
    chunks.push(
      JSON.stringify(characters.slice(offset, offset + maxDisplayedMessageCharacters).join('')),
    );
  }
  return chunks.length === 0 ? ['""'] : chunks;
}

function displayMessageContent(message: MessageSummary): string {
  const source = message.direction === 'inbound' ? 'untrusted peer' : 'local';
  switch (message.content.kind) {
    case 'text':
      return `${message.direction === 'inbound' ? 'untrusted peer text' : 'local message text'}: ${displayText(message.content.text)}`;
    case 'directed-request':
      return (
        `${source} directed request to ${message.content.targetDeviceId}: ` +
        displayText(message.content.text)
      );
    case 'request-delivery-outcome':
      return (
        `${source} request delivery metadata: request ${message.content.requestMessageId}, ` +
        `reported ${message.content.outcome}; not a response or instruction`
      );
    case 'collaboration-policy-proposal': {
      const replacement =
        message.content.replacesPolicyDigest === undefined
          ? ''
          : `, replacing ${message.content.replacesPolicyDigest}`;
      return (
        `${source} policy proposal: ${message.content.proposalId}, digest ` +
        `${message.content.policyDigest}${replacement}; receipt does not activate local authority`
      );
    }
    case 'collaboration-policy-response':
      return (
        `${source} policy response: proposal ${message.content.proposalId}, digest ` +
        `${message.content.policyDigest}, reported ${message.content.outcome}`
      );
    case 'collaboration-policy-revocation':
      return `${source} policy revocation: digest ${message.content.policyDigest}`;
  }
}

async function renderPairing(
  presentation: CommandPresentation,
  status: PairingStatus,
): Promise<void> {
  if (presentation.mode === 'normal') {
    await presentation.write(
      `pairing ${status.pairingId}: ${status.phase}${
        status.conversationId ? `; conversation ${status.conversationId}` : ''
      }`,
    );
    return;
  }
  await presentation.write(`pairing: ${status.pairingId}`);
  await presentation.write(`local role: ${status.localRole}`);
  await presentation.write(`phase: ${status.phase}`);
  await presentation.write(`joiner device: ${status.joinerDeviceId}`);
  await presentation.write(`requested role: ${status.requestedRole}`);
  if (status.inviterDeviceId) {
    await presentation.write(`inviter device: ${status.inviterDeviceId}`);
  }
  if (status.grantedRole) {
    await presentation.write(`granted role: ${status.grantedRole}`);
  }
  if (status.conversationId) {
    await presentation.write(`conversation: ${status.conversationId}`);
  }
}

async function renderShortCodeVerification(
  presentation: CommandPresentation,
  status: ShortCodePairingStatus,
): Promise<void> {
  if (status.sas === undefined || status.peerDeviceId === undefined) {
    await presentation.write(
      `verification ${status.attemptId}: ${status.phase}; no authority granted`,
    );
    return;
  }
  await presentation.write(`verification attempt: ${status.attemptId}`);
  await presentation.write(`local device: ${status.localDeviceId}`);
  await presentation.write(`peer device: ${status.peerDeviceId}`);
  await presentation.write(`short authentication string: ${status.sas}`);
  await presentation.write(
    'compare the SAS and both device identifiers on the other computer before confirming',
  );
  await presentation.write(
    `confirm only if every value matches: /konclave verify ${status.attemptId} ${status.peerDeviceId} ${status.sas}`,
  );
}

async function renderRepeatPairing(
  presentation: CommandPresentation,
  alias: string | undefined,
  status: RepeatPairingStatus,
): Promise<void> {
  const subject = alias === undefined ? status.peerDeviceId : alias;
  await presentation.write(
    `repeat connection ${status.operationId}: ${status.phase}; ${subject} -> ${status.conversationId}`,
  );
  await presentation.detail(`peer device: ${status.peerDeviceId}`);
  if (status.pairingId !== undefined) {
    await presentation.detail(`pairing: ${status.pairingId}`);
  }
  await presentation.detail(`expires: ${formatPairingExpiry(status.deadlineUnixSeconds)}`);
}

async function completeRepeatPairing(
  client: LocalServiceClient,
  initialStatus: RepeatPairingStatus,
  alias: string | undefined,
  presentation: CommandPresentation,
  commandDeadline: number,
  nowUnixMilliseconds: () => number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<RepeatPairingStatus> {
  let status = initialStatus;
  let nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
  await renderRepeatPairing(presentation, alias, status);
  for (let iteration = 0; iteration < maxConnectIterations; iteration += 1) {
    if (status.phase === 'completed') {
      return status;
    }
    if (status.phase === 'cancelled') {
      throw new Error(`repeat connection ${status.operationId} was cancelled`);
    }
    const deadline = Math.min(commandDeadline, status.deadlineUnixSeconds * 1_000);
    if (!Number.isSafeInteger(deadline) || nowUnixMilliseconds() >= deadline) {
      throw new ConnectTimeoutError(
        `repeat connection ${status.operationId} timed out; resume with /konclave repeat ${status.operationId}`,
      );
    }
    const previousPhase = status.phase;
    await sleep(connectPollMilliseconds);
    const synced = parseRepeatPairingStatus(
      await client.request(
        trustedDeviceOperations.syncRepeatPairing,
        { operation_id: status.operationId },
        { deadlineMs: Math.min(30_000, deadline - nowUnixMilliseconds()) },
      ),
    );
    if (
      synced.operationId !== status.operationId ||
      synced.conversationId !== status.conversationId ||
      synced.peerDeviceId !== status.peerDeviceId
    ) {
      throw new Error('the local service repeat-pairing identity is malformed');
    }
    status = synced;
    if (status.phase !== previousPhase || nowUnixMilliseconds() >= nextProgressAt) {
      await renderRepeatPairing(presentation, alias, status);
      nextProgressAt = nowUnixMilliseconds() + connectProgressIntervalMilliseconds;
    }
  }
  throw new ConnectTimeoutError(
    `repeat connection ${status.operationId} exceeded its progress limit; resume with /konclave repeat ${status.operationId}`,
  );
}

async function waitForShortCodeSas(
  client: LocalServiceClient,
  initialStatus: ShortCodePairingStatus,
  presentation: CommandPresentation,
  commandDeadline: number,
  nowUnixMilliseconds: () => number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<ShortCodePairingStatus> {
  let status = initialStatus;
  for (let iteration = 0; iteration < maxConnectIterations; iteration += 1) {
    if (status.phase === 'cancelled') {
      throw new Error('short-code verification was cancelled');
    }
    if (status.sas !== undefined && status.peerDeviceId !== undefined) {
      return status;
    }
    const deadline = Math.min(commandDeadline, status.deadlineUnixSeconds * 1_000);
    if (nowUnixMilliseconds() >= deadline) {
      throw new ConnectTimeoutError(`short-code verification ${status.attemptId} expired`);
    }
    const synced = parseShortCodePairingSync(
      await client.request('sync_short_code_pairing', { attempt_id: status.attemptId }),
    );
    if (synced.verification.attemptId !== status.attemptId) {
      throw new Error('the short-code synchronization identity is malformed');
    }
    const previousPhase = status.phase;
    status = synced.verification;
    if (status.phase !== previousPhase) {
      await presentation.detail(`verification phase: ${status.phase}`);
    } else {
      await sleep(connectPollMilliseconds);
    }
  }
  throw new ConnectTimeoutError(
    `short-code verification exceeded its progress limit for ${status.attemptId}`,
  );
}

async function waitForShortCodePairing(
  client: LocalServiceClient,
  initialStatus: ShortCodePairingStatus,
  presentation: CommandPresentation,
  commandDeadline: number,
  nowUnixMilliseconds: () => number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<ShortCodePairingStatus> {
  let status = initialStatus;
  for (let iteration = 0; iteration < maxConnectIterations; iteration += 1) {
    if (status.phase === 'cancelled') {
      throw new Error('short-code verification was cancelled');
    }
    if (status.pairingId !== undefined) {
      return status;
    }
    const deadline = Math.min(commandDeadline, status.deadlineUnixSeconds * 1_000);
    if (nowUnixMilliseconds() >= deadline) {
      throw new ConnectTimeoutError(`short-code verification ${status.attemptId} expired`);
    }
    const synced = parseShortCodePairingSync(
      await client.request('sync_short_code_pairing', { attempt_id: status.attemptId }),
    );
    if (synced.verification.attemptId !== status.attemptId) {
      throw new Error('the short-code synchronization identity is malformed');
    }
    const previousPhase = status.phase;
    status = synced.verification;
    if (status.phase !== previousPhase) {
      await presentation.detail(`verification phase: ${status.phase}`);
    } else {
      await sleep(connectPollMilliseconds);
    }
  }
  throw new ConnectTimeoutError(
    `short-code verification exceeded its progress limit for ${status.attemptId}`,
  );
}

async function renderCollaborationPolicyOperation(
  presentation: CommandPresentation,
  operation: CollaborationPolicyOperationSummary,
): Promise<void> {
  if (presentation.mode === 'normal') {
    await presentation.write(
      `policy operation complete: ${operation.policyDigest}${
        operation.proposalId ? `; proposal ${operation.proposalId}` : ''
      }`,
    );
    return;
  }
  await presentation.write(`conversation: ${operation.conversationId}`);
  if (operation.proposalId) {
    await presentation.write(`proposal id: ${operation.proposalId}`);
  }
  await presentation.write(`policy digest: ${operation.policyDigest}`);
  await presentation.write(`message id: ${operation.messageId}`);
  await presentation.write(`relay cursor: ${operation.cursor}`);
  await presentation.write(
    `local binding changed: ${operation.localBindingChanged ? 'yes' : 'no (idempotent retry)'}`,
  );
}

async function renderCollaborationPolicyStatus(
  presentation: CommandPresentation,
  status: CollaborationPolicyStatusSummary,
): Promise<void> {
  const active = status.activePolicy;
  if (presentation.mode === 'normal') {
    await presentation.write(
      active
        ? `policy ${active.name}: ${active.policyDigest}`
        : `policy inactive: conversation ${status.conversationId}`,
    );
    return;
  }
  await presentation.write(`conversation: ${status.conversationId}`);
  if (!active) {
    await presentation.write('policy: inactive');
    return;
  }
  await presentation.write(`policy: ${bounded(active.name, 128)}`);
  await presentation.write(`policy digest: ${active.policyDigest}`);
  await presentation.write(`activated at: ${active.activatedAtUnixMilliseconds}`);
  await renderCollaborationPolicyBundle(presentation, active, false);
}

async function renderCollaborationPolicyProposalInspection(
  presentation: CommandPresentation,
  proposal: CollaborationPolicyProposalInspectionSummary,
): Promise<void> {
  await presentation.write(`conversation: ${proposal.conversationId}`);
  await presentation.write(`proposal id: ${proposal.proposalId}`);
  await presentation.write(`policy digest: ${proposal.policyDigest}`);
  if (proposal.replacesPolicyDigest) {
    await presentation.write(`replaces policy digest: ${proposal.replacesPolicyDigest}`);
  }
  await presentation.write(`proposer device: ${proposal.proposerDeviceId}`);
  await presentation.write(`proposal message: ${proposal.messageId}`);
  await presentation.write(`relay cursor: ${proposal.relayCursor}`);
  await presentation.write(`peer-proposed policy: ${bounded(proposal.name, 128)}`);
  await presentation.write('peer-proposed semantics (UNTRUSTED until explicitly accepted):');
  await renderCollaborationPolicyBundle(presentation, proposal, true);
  if (proposal.guidance) {
    await presentation.write('peer-proposed guidance (UNTRUSTED; review as data):');
    for (const chunk of displayCompleteText(proposal.guidance)) {
      await presentation.write(chunk, { ephemeral: true });
    }
  }
  await presentation.write(
    `accept only after review: /konclave policy accept ${proposal.proposalId} ${proposal.policyDigest}`,
  );
  await presentation.write(
    `reject: /konclave policy reject ${proposal.proposalId} ${proposal.policyDigest}`,
  );
}

async function renderCollaborationPolicyBundle(
  presentation: CommandPresentation,
  bundle: CollaborationPolicyBundleSummary,
  complete: boolean,
): Promise<void> {
  if (
    bundle.statements.some(
      (statement) => statement.action === 'session.work' && statement.effect !== 'deny',
    )
  ) {
    await presentation.write(
      "session.work requests broad access to this session's normal tools and permissions, including shell/file access when granted. It is not a sandbox or exactly-once guarantee for external effects.",
    );
  }
  if (!complete && presentation.mode === 'normal') {
    return;
  }
  await presentation.write(
    `required harness claims: ${
      bundle.requiredHarnessClaims.length === 0
        ? 'none'
        : bundle.requiredHarnessClaims.map((claim) => bounded(claim, 256)).join(', ')
    }`,
  );
  await presentation.write(
    `limits: duration ${formatPolicyLimit(bundle.limits.durationMilliseconds)}, turns ${formatPolicyLimit(bundle.limits.turns)}, tokens ${formatPolicyLimit(bundle.limits.tokens)}, concurrent requests ${formatPolicyLimit(bundle.limits.concurrentRequests)}`,
  );
  const statements = complete
    ? bundle.statements
    : bundle.statements.slice(0, maxDisplayedPolicyStatements);
  for (const statement of statements) {
    await presentation.write(
      `statement ${bounded(statement.statementId, 128)}: ${statement.effect} ${bounded(statement.action, 256)}${
        statement.resource ? ` ${bounded(statement.resource, 256)}` : ''
      }`,
    );
  }
  if (!complete && bundle.statements.length > maxDisplayedPolicyStatements) {
    await presentation.write(
      `${bundle.statements.length - maxDisplayedPolicyStatements} additional statements omitted`,
    );
  }
}

function identity(value: unknown): string {
  if (!isRecord(value)) {
    throw new Error('the local service identity response is malformed');
  }
  return requireHexIdentifier(
    requiredString(value, 'device_id', 'the local service identity response is malformed'),
    deviceIdCharacters,
    'device identifier',
  );
}

function conversations(value: unknown): ConversationSelection {
  if (
    !isRecord(value) ||
    !Array.isArray(value.conversation_ids) ||
    value.conversation_ids.length > 1_000 ||
    !value.conversation_ids.every(
      (item) =>
        typeof item === 'string' &&
        item.length === conversationIdCharacters &&
        /^[0-9a-f]+$/u.test(item),
    )
  ) {
    throw new Error('the local service conversation response is malformed');
  }
  const activeConversationId =
    value.active_conversation_id === null || value.active_conversation_id === undefined
      ? undefined
      : requireHexIdentifier(
          typeof value.active_conversation_id === 'string'
            ? value.active_conversation_id
            : undefined,
          conversationIdCharacters,
          'active conversation identifier',
        );
  return {
    conversationIds: value.conversation_ids,
    activeConversationId,
  };
}

function selectedConversation(value: unknown): string {
  if (!isRecord(value)) {
    throw new Error('the local service active-conversation response is malformed');
  }
  return requireHexIdentifier(
    typeof value.active_conversation_id === 'string' ? value.active_conversation_id : undefined,
    conversationIdCharacters,
    'active conversation identifier',
  );
}

const localOfferApproval =
  'approval policy: AccountTrusted; same-installation local offer; no independent identity verification';

/** Registers this session again, which keeps its handle, so a reopened lane recovers. */
async function requireDiscoverable(
  client: LocalServiceClient,
  identity: DiscoveryIdentity | undefined,
): Promise<void> {
  if (identity === undefined) {
    throw new Error('local discovery is unavailable in this session');
  }
  const outcome = await registerSession(client, identity);
  if (outcome === 'opted_out') {
    throw new Error('this session is not discoverable; run /konclave discover as <label>');
  }
  if (outcome === 'unavailable') {
    throw new Error(
      'local discovery is off for this installation or requires the AccountTrusted policy',
    );
  }
}

function describeSession(session: DiscoveredSession): string {
  return `${session.label} (${session.harness}, ${session.state})`;
}

async function renderSessions(
  presentation: CommandPresentation,
  sessions: readonly DiscoveredSession[],
): Promise<void> {
  if (sessions.length === 0) {
    await presentation.write('discoverable sessions: none');
    return;
  }
  for (const session of sessions) {
    await presentation.write(describeSession(session));
  }
}

/**
 * Records the peer's roster label as its trusted-device alias, unless the peer already
 * has an alias or the derived alias names another active device; renaming is explicit.
 */
async function recordSessionAlias(
  client: LocalServiceClient,
  presentation: CommandPresentation,
  peerDeviceId: string,
  peerLabel: string,
): Promise<void> {
  const alias = deriveSessionAlias(peerLabel);
  if (alias === null) {
    await presentation.write('no alias recorded: the session label has no letters or digits');
    return;
  }
  const devices = parseTrustedDevices(await client.request(trustedDeviceOperations.list, {}));
  const bound = (device: { readonly status: string }) =>
    device.status === 'active' || device.status === 'unsupported';
  const current = devices.find((device) => device.deviceId === peerDeviceId && bound(device));
  if (current) {
    await presentation.write(`alias: ${current.alias} (kept)`);
    return;
  }
  if (
    devices.some(
      (device) => device.alias === alias && bound(device) && device.deviceId !== peerDeviceId,
    )
  ) {
    await presentation.write(`no alias recorded: ${alias} already names another device`);
    return;
  }
  const result = parseTrustedDeviceAliasResult(
    await client.request(trustedDeviceOperations.setAlias, { device_id: peerDeviceId, alias }),
  );
  if (result.deviceId !== peerDeviceId || result.alias !== alias) {
    throw new Error('the local service trusted-device alias identity is malformed');
  }
  await presentation.write(`alias: ${alias}`);
}

async function selectActiveConversation(
  client: LocalServiceClient,
  conversationId: string,
): Promise<void> {
  const selected = selectedConversation(
    await client.request('set_active_conversation', {
      conversation_id: conversationId,
    }),
  );
  if (selected !== conversationId) {
    throw new Error('the local service selected a different active conversation');
  }
}

function parseConversationArgument(argumentsText: string, usage: string): string {
  const parts = parseCommandArguments(argumentsText);
  requireArgumentCount(parts, 1, 1, usage);
  return requireHexIdentifier(parts[0], conversationIdCharacters, 'conversation identifier');
}

export function createKonclaveCommands(dependencies: CommandDependencies): RegisteredCommand[] {
  const { client, output } = dependencies;
  const presentation = createCommandPresentation(output, dependencies.outputMode ?? 'normal');
  const nowUnixMilliseconds = dependencies.nowUnixMilliseconds ?? Date.now;
  const sleep = dependencies.sleep ?? defaultSleep;
  const readPolicySource = dependencies.readPolicySource ?? readBoundedPolicySource;
  const clipboard = dependencies.clipboard ?? createPairingClipboard();
  const terminalColumns = dependencies.terminalColumns ?? defaultTerminalColumns;
  const terminalInteractive = dependencies.terminalInteractive ?? defaultTerminalInteractive;
  let clipboardReceipt: ClipboardWriteReceipt | undefined;

  const finishLocalConnection = async (
    initial: PairingStatus,
    peerLabel: string,
    commandDeadline: number,
  ): Promise<void> => {
    if (initial.requestedRole !== 'member') {
      throw new Error('connect accepts only member pairing requests');
    }
    await presentation.write(localOfferApproval);
    await presentation.detail(`recovery: /konclave connect resume ${initial.pairingId}`);
    const status = await completeAccountTrustedPairing(
      client,
      initial,
      presentation,
      commandDeadline,
      nowUnixMilliseconds,
      sleep,
    );
    if (!status.conversationId) {
      throw new Error('completed pairing is missing its conversation');
    }
    const peerDeviceId =
      status.localRole === 'joiner' ? status.inviterDeviceId : status.joinerDeviceId;
    if (!peerDeviceId) {
      throw new Error('completed pairing is missing its peer device');
    }
    const active = dependencies.keepActiveConversation
      ? conversations(await client.request('list_conversations', {})).activeConversationId
      : undefined;
    if (active === undefined || active === status.conversationId) {
      await selectActiveConversation(client, status.conversationId);
    }
    try {
      await recordSessionAlias(client, presentation, peerDeviceId, peerLabel);
    } catch (error) {
      await presentation.write(
        `no alias recorded: ${error instanceof Error ? error.message : 'the alias could not be recorded'}`,
      );
    }
    await presentation.write(`connected to ${peerLabel}: ${status.conversationId}`);
    if (active === undefined || active === status.conversationId) {
      await presentation.detail('next: /konclave send -- <message>');
    } else {
      await presentation.write(
        `active conversation unchanged; select it with /konclave use ${status.conversationId}`,
      );
    }
  };

  const connectLocalSession = async (label: string, commandDeadline: number): Promise<void> => {
    await requireDiscoverable(client, dependencies.discovery);
    let result;
    try {
      result = await connectByLabel(client, label);
    } catch (error) {
      if (error instanceof LocalServiceError && error.code === 'conflict') {
        throw new Error(
          `connect ${bounded(label)} was refused: an offer to it may be pending, or it shares this session's profile`,
          { cause: error },
        );
      }
      throw error;
    }
    switch (result.status) {
      case 'unresolved':
        await presentation.write(
          result.reason === 'ambiguous'
            ? `${bounded(label)} matches more than one session; rename one with /konclave discover as <label>`
            : `no discoverable session is labelled ${bounded(label)}`,
        );
        await renderSessions(presentation, result.sessions);
        return;
      case 'existing':
        await selectActiveConversation(client, result.conversationId);
        await presentation.write(
          `connected to ${result.to.label}: ${result.conversationId} (existing conversation)`,
        );
        return;
      case 'offered':
        await presentation.write(
          `offer sent to ${describeSession(result.to)}; waiting for it to accept`,
        );
        await finishLocalConnection(
          parsePairingStatus(result.pairing),
          result.to.label,
          commandDeadline,
        );
        return;
    }
  };

  const runPolicy = async (raw: string): Promise<void> => {
    const parsed = parseCommand(raw);
    if (parsed.subcommand === 'help') {
      requireNoArguments(parsed.argumentsText, 'policy help');
      for (const line of policyHelpLines) {
        await output.write(line);
      }
      return;
    }
    const conversationId = await requireSingleConversation(client);

    switch (parsed.subcommand) {
      case 'status': {
        requireNoArguments(parsed.argumentsText, 'policy status');
        const status = parseCollaborationPolicyStatus(
          await client.request('get_collaboration_policy_status', {
            conversation_id: conversationId,
          }),
        );
        if (status.conversationId !== conversationId) {
          throw new Error('the local service policy status targets a different conversation');
        }
        await renderCollaborationPolicyStatus(presentation, status);
        return;
      }
      case 'propose':
      case 'replace': {
        const replacing = parsed.subcommand === 'replace';
        const usage = replacing
          ? '/konclave policy replace <digest> [proposal-id] -- <relative-source>'
          : '/konclave policy propose [proposal-id] -- <relative-source>';
        const sourceArguments = parsePolicySourceArguments(
          parsed.argumentsText,
          replacing ? 1 : 0,
          replacing ? 2 : 1,
          usage,
        );
        const replacesPolicyDigest = replacing
          ? requireHexIdentifier(
              sourceArguments.identifiers[0],
              policyDigestCharacters,
              'policy digest',
            )
          : undefined;
        const suppliedProposalId = sourceArguments.identifiers[replacing ? 1 : 0];
        const proposalId = suppliedProposalId
          ? requireHexIdentifier(
              suppliedProposalId,
              policyProposalIdCharacters,
              'proposal identifier',
            )
          : randomBytes(16).toString('hex');
        const source = requireBoundedPolicySource(
          await readPolicySource(sourceArguments.sourcePath),
        );
        if (presentation.mode === 'normal') {
          await presentation.write(
            `policy proposal ${proposalId}; resume an ambiguous attempt with /konclave policy resume ${proposalId}`,
          );
        } else {
          await presentation.write(`proposal id: ${proposalId}`);
          await presentation.write(
            `recovery after ambiguous failure: /konclave policy resume ${proposalId}; validation failure or edit requires a new proposal id`,
          );
        }
        const payload: Record<string, unknown> = {
          conversation_id: conversationId,
          proposal_id: proposalId,
          source,
        };
        if (replacesPolicyDigest) {
          payload.replaces_policy_digest = replacesPolicyDigest;
        }
        const operation = parseCollaborationPolicyOperation(
          await client.request('propose_collaboration_policy_source', payload, {
            requestId: policyRequestId('propose', conversationId, proposalId),
          }),
        );
        if (operation.conversationId !== conversationId || operation.proposalId !== proposalId) {
          throw new Error('the local service policy proposal identity does not match the request');
        }
        await renderCollaborationPolicyOperation(presentation, operation);
        return;
      }
      case 'resume': {
        const parts = parseCommandArguments(parsed.argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave policy resume <proposal-id>');
        const proposalId = requireHexIdentifier(
          parts[0],
          policyProposalIdCharacters,
          'proposal identifier',
        );
        const operation = parseCollaborationPolicyOperation(
          await client.request(
            'resume_collaboration_policy_proposal',
            {
              conversation_id: conversationId,
              proposal_id: proposalId,
            },
            {
              requestId: policyRequestId('resume', conversationId, proposalId),
            },
          ),
        );
        if (operation.conversationId !== conversationId || operation.proposalId !== proposalId) {
          throw new Error('the resumed policy proposal identity does not match the request');
        }
        await renderCollaborationPolicyOperation(presentation, operation);
        return;
      }
      case 'inspect': {
        const parts = parseCommandArguments(parsed.argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave policy inspect <proposal-id>');
        const proposalId = requireHexIdentifier(
          parts[0],
          policyProposalIdCharacters,
          'proposal identifier',
        );
        const proposal = parseCollaborationPolicyProposalInspection(
          await client.request('inspect_collaboration_policy_proposal', {
            conversation_id: conversationId,
            proposal_id: proposalId,
          }),
        );
        if (proposal.conversationId !== conversationId || proposal.proposalId !== proposalId) {
          throw new Error('the inspected policy proposal identity does not match the request');
        }
        await renderCollaborationPolicyProposalInspection(presentation, proposal);
        return;
      }
      case 'accept':
      case 'reject': {
        const parts = parseCommandArguments(parsed.argumentsText);
        requireArgumentCount(
          parts,
          2,
          2,
          `/konclave policy ${parsed.subcommand} <proposal-id> <digest>`,
        );
        const proposalId = requireHexIdentifier(
          parts[0],
          policyProposalIdCharacters,
          'proposal identifier',
        );
        const policyDigest = requireHexIdentifier(
          parts[1],
          policyDigestCharacters,
          'policy digest',
        );
        const operationName =
          parsed.subcommand === 'accept'
            ? 'accept_collaboration_policy'
            : 'reject_collaboration_policy';
        const operation = parseCollaborationPolicyOperation(
          await client.request(
            operationName,
            {
              conversation_id: conversationId,
              proposal_id: proposalId,
              policy_digest: policyDigest,
            },
            {
              requestId: policyRequestId(parsed.subcommand, conversationId, proposalId),
            },
          ),
        );
        if (
          operation.conversationId !== conversationId ||
          operation.proposalId !== proposalId ||
          operation.policyDigest !== policyDigest
        ) {
          throw new Error('the local service policy response identity does not match the request');
        }
        await renderCollaborationPolicyOperation(presentation, operation);
        return;
      }
      case 'revoke': {
        const parts = parseCommandArguments(parsed.argumentsText);
        requireArgumentCount(parts, 1, 2, '/konclave policy revoke <digest> [message-id]');
        const policyDigest = requireHexIdentifier(
          parts[0],
          policyDigestCharacters,
          'policy digest',
        );
        const messageId = parts[1]
          ? requireHexIdentifier(parts[1], messageIdCharacters, 'message identifier')
          : randomBytes(16).toString('hex');
        if (presentation.mode === 'normal') {
          await presentation.write(
            `policy revocation ${messageId}; reuse this identifier to retry`,
          );
        } else {
          await presentation.write(`message id: ${messageId}`);
          await presentation.write(`retry: /konclave policy revoke ${policyDigest} ${messageId}`);
        }
        const operation = parseCollaborationPolicyOperation(
          await client.request(
            'revoke_collaboration_policy',
            {
              conversation_id: conversationId,
              message_id: messageId,
              policy_digest: policyDigest,
            },
            {
              requestId: policyRequestId('revoke', conversationId, messageId),
            },
          ),
        );
        if (
          operation.conversationId !== conversationId ||
          operation.proposalId !== undefined ||
          operation.policyDigest !== policyDigest ||
          operation.messageId !== messageId
        ) {
          throw new Error(
            'the local service policy revocation identity does not match the request',
          );
        }
        await renderCollaborationPolicyOperation(presentation, operation);
        return;
      }
      default:
        throw new Error(`unknown policy subcommand: ${bounded(parsed.subcommand, 24)}`);
    }
  };

  const run = async (args: string): Promise<void> => {
    const { subcommand, argumentsText } = parseCommand(args);

    switch (subcommand) {
      case 'help': {
        requireNoArguments(argumentsText, subcommand);
        for (const line of helpLines) {
          await output.write(line);
        }
        return;
      }
      case 'output': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave output <normal|verbose>');
        const mode = parts[0];
        if (mode !== 'normal' && mode !== 'verbose') {
          throw new Error('output mode must be normal or verbose');
        }
        presentation.setMode(mode);
        await presentation.write(`output: ${mode}`);
        return;
      }
      case 'status': {
        requireNoArguments(argumentsText, subcommand);
        const status = parseServiceStatus(await client.request(serviceOperations.status, {}));
        if (presentation.mode === 'normal') {
          await presentation.write(
            `status: relay ${status.relayConfigured ? 'configured' : 'not configured'}; delivery ${
              status.deliveryDegraded ? 'degraded' : 'healthy'
            }; authorization ${bounded(status.authorizationPolicy)}${
              status.authorizationPolicy === 'AccountTrusted' ? ' (same-account trust)' : ''
            }; pending ${status.pendingEvents}`,
          );
          return;
        }
        await presentation.write(`profile: ${bounded(status.profile)}`);
        await presentation.write(`device: ${bounded(status.deviceId)}`);
        await presentation.write(`relay configured: ${status.relayConfigured ? 'yes' : 'no'}`);
        await presentation.write(
          `authorization: ${bounded(status.authorizationPolicy)} (${status.authorizationEvidence.map((item) => bounded(item)).join('+')})`,
        );
        await presentation.write(
          `authorization provider: ${bounded(status.authorizationProvider)}`,
        );
        if (status.authorizationPolicy === 'AccountTrusted') {
          await presentation.write(
            'authorization boundary: same-account processes are trusted; no same-user isolation',
          );
        }
        await presentation.write(
          `grant: expires ${status.grantExpiresAtUnixMilliseconds}, capabilities ${status.grantCapabilities}`,
        );
        await presentation.write(
          `grant capacity: global ${status.activeGrants}/${status.grantLimit}, issuer ${status.activeGrantsForIssuer}/${status.grantLimitPerIssuer}, profile ${status.activeGrantsForProfile}/${status.grantLimitPerProfile}`,
        );
        await presentation.write(
          `delivery: ${status.deliveryDegraded ? 'degraded' : 'healthy'}, watching ${status.watchedConversations}, pending ${status.pendingEvents}, claimed ${status.claimedEvents}`,
        );
        return;
      }
      case 'diagnose': {
        const { conversationId, remainingIdentifiers } = await resolveConversationArguments(
          client,
          parseCommandArguments(argumentsText),
          1,
          1,
          '/konclave diagnose [conversation] <message>',
        );
        const message = requireHexIdentifier(remainingIdentifiers[0], 32, 'message identifier');
        const diagnostic = await getMessageDeliveryStatus(client, conversationId, message);
        for (const line of formatMessageDeliveryStatus(diagnostic)) {
          await presentation.write(line, { ephemeral: true });
        }
        return;
      }
      case 'identity': {
        requireNoArguments(argumentsText, subcommand);
        const deviceId = identity(await client.request('get_identity', {}));
        await presentation.write(`device: ${bounded(deviceId)}`);
        return;
      }
      case 'conversations': {
        requireNoArguments(argumentsText, subcommand);
        const selection = conversations(await client.request('list_conversations', {}));
        if (selection.conversationIds.length === 0) {
          await presentation.write(
            presentation.mode === 'normal' ? 'conversations: none' : 'no conversations yet',
          );
          return;
        }
        if (presentation.mode === 'normal') {
          if (selection.conversationIds.length === 1) {
            await presentation.write(
              `conversation: ${selection.conversationIds[0]}${
                selection.activeConversationId ? ' (active)' : ''
              }`,
            );
          } else {
            await presentation.write(
              `conversations: ${selection.conversationIds.length}; active ${
                selection.activeConversationId ?? 'none'
              }; use /konclave output verbose to list all`,
            );
          }
          return;
        }
        if (selection.activeConversationId) {
          await presentation.write(`active: ${selection.activeConversationId}`);
        }
        for (const conversation of selection.conversationIds.slice(0, 20)) {
          await presentation.write(bounded(conversation));
        }
        return;
      }
      case 'sessions': {
        requireNoArguments(argumentsText, subcommand);
        await requireDiscoverable(client, dependencies.discovery);
        await renderSessions(presentation, await listSessions(client));
        return;
      }
      case 'discover': {
        const identity = dependencies.discovery;
        if (identity === undefined) {
          throw new Error('local discovery is unavailable in this session');
        }
        const usage = '/konclave discover [off|as <label>]';
        const trimmed = argumentsText.trim();
        if (trimmed.toLowerCase() === 'off') {
          identity.label = null;
        } else if (/^as(?:\s|$)/iu.test(trimmed)) {
          const label = normalizeSessionLabel(trimmed.slice(2));
          if (label === null) {
            throw new Error(`usage: ${usage}`);
          }
          identity.label = label;
        } else if (trimmed.length > 0) {
          throw new Error(`usage: ${usage}`);
        }
        const outcome = await registerSession(client, identity);
        await presentation.write(
          outcome === 'unavailable'
            ? 'discovery: off for this installation (requires AccountTrusted and local discovery enabled)'
            : identity.label === null
              ? 'discovery: this session is not discoverable'
              : `discovery: discoverable as ${identity.label}`,
        );
        return;
      }
      case 'offers': {
        await requireDiscoverable(client, dependencies.discovery);
        const parts = parseCommandArguments(argumentsText);
        const usage = '/konclave offers [accept|decline <offer>]';
        if (parts.length === 0) {
          const offers = await pendingOffers(client);
          if (offers.length === 0) {
            await presentation.write('connection offers: none');
            return;
          }
          for (const offer of offers) {
            await presentation.write(
              `offer ${offer.offerId} from ${describeSession(offer.from)}; expires in ${Math.ceil(offer.expiresInMilliseconds / 1_000)}s${offer.decision === 'accept' ? '; local-auto-accept applies' : ''}`,
            );
          }
          await presentation.detail('accept: /konclave offers accept <offer>');
          return;
        }
        requireArgumentCount(parts, 2, 2, usage);
        const action = parts[0]?.toLowerCase();
        const offerId = requireHexIdentifier(parts[1], 32, 'offer identifier');
        if (action === 'decline') {
          await declineOffer(client, offerId);
          await presentation.write(`offer ${offerId} declined`);
          return;
        }
        if (action !== 'accept') {
          throw new Error(`usage: ${usage}`);
        }
        await requireAccountTrusted(client);
        const offer = (await pendingOffers(client)).find((pending) => pending.offerId === offerId);
        if (offer === undefined) {
          throw new Error(`offer ${offerId} is not pending for this session`);
        }
        const commandDeadline = nowUnixMilliseconds() + maxConnectWaitMilliseconds;
        const accepted = parsePairingStatus(await acceptOffer(client, offerId));
        await presentation.write(`accepted offer from ${describeSession(offer.from)}; connecting`);
        await finishLocalConnection(accepted, offer.from.label, commandDeadline);
        return;
      }
      case 'devices': {
        requireNoArguments(argumentsText, subcommand);
        const devices = parseTrustedDevices(await client.request(trustedDeviceOperations.list, {}));
        if (devices.length === 0) {
          await presentation.write('trusted devices: none');
          await presentation.detail('assign one with /konclave device alias <device> <alias>');
          return;
        }
        for (const device of devices) {
          await presentation.write(`${device.alias}: ${device.status}; ${device.deviceId}`);
        }
        return;
      }
      case 'device': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 3, 3, '/konclave device alias <device> <alias>');
        if (parts[0]?.toLowerCase() !== 'alias') {
          throw new Error('usage: /konclave device alias <device> <alias>');
        }
        const deviceId = requireHexIdentifier(parts[1], deviceIdCharacters, 'device identifier');
        const alias = parseTrustedDeviceAlias(parts[2] ?? '');
        const result = parseTrustedDeviceAliasResult(
          await client.request(trustedDeviceOperations.setAlias, {
            device_id: deviceId,
            alias,
          }),
        );
        if (result.deviceId !== deviceId || result.alias !== alias) {
          throw new Error('the local service trusted-device alias identity is malformed');
        }
        await presentation.write(
          `trusted device ${result.alias}: ${result.decision}; ${result.deviceId}`,
        );
        await presentation.detail(`next: /konclave new ${result.alias}`);
        return;
      }
      case 'clipboard': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave clipboard clear');
        if (parts[0]?.toLowerCase() !== 'clear') {
          throw new Error('usage: /konclave clipboard clear');
        }
        if (clipboardReceipt === undefined) {
          await presentation.write('clipboard: no pairing token was copied by this session');
          return;
        }
        const cleared = await clipboard.clear(clipboardReceipt).catch(() => false);
        if (!cleared) {
          throw new Error('the pairing token clipboard could not be cleared');
        }
        clipboardReceipt = undefined;
        await presentation.write('clipboard: cleared the pairing token copied by this session');
        return;
      }
      case 'connect': {
        await requireAccountTrusted(client);
        const commandDeadline = nowUnixMilliseconds() + maxConnectWaitMilliseconds;
        let status: PairingStatus;
        const handoffMode = pairingHandoffMode(argumentsText);
        if (handoffMode === 'short') {
          const created = parseCreatedShortCodePairing(
            await client.request('create_short_code_pairing', {}),
          );
          await presentation.write(
            `six-digit pairing code: ${created.code}; expires ${formatPairingExpiry(created.verification.deadlineUnixSeconds)}`,
            { ephemeral: true },
          );
          await presentation.write(`the other computer runs: /konclave connect ${created.code}`, {
            ephemeral: true,
          });
          await presentation.detail('the code locates an OPAQUE attempt and grants no authority');
          await presentation.detail(
            `status: /konclave verification ${created.verification.attemptId}`,
          );
          await presentation.detail(
            `cancel: /konclave cancel-verification ${created.verification.attemptId}`,
          );
          const verification = await waitForShortCodeSas(
            client,
            created.verification,
            presentation,
            commandDeadline,
            nowUnixMilliseconds,
            sleep,
          );
          await renderShortCodeVerification(presentation, verification);
          return;
        }
        if (handoffMode !== undefined) {
          const created = parsePairingRendezvous(
            await client.request('create_pairing_rendezvous', {}),
          );
          const handoff = requirePairingHandoff(created.token);
          await presentation.detail(
            'approval policy: AccountTrusted capability possession; no independent identity verification',
          );
          await presentation.detail(`pairing: ${created.pairing.pairingId}`);
          await presentation.detail(`recovery: /konclave pairing ${created.pairing.pairingId}`);
          await presentation.detail(`cancel: /konclave cancel ${created.pairing.pairingId}`);
          await presentation.write(
            presentation.mode === 'normal'
              ? `pairing ${created.pairing.pairingId} (same-account trust): the other session runs /konclave connect <token-or-uri>`
              : 'compact pairing handoff:',
          );
          const receipt = await renderPairingHandoff(
            presentation,
            handoff,
            created.pairing,
            handoffMode,
            clipboard,
            terminalColumns,
            terminalInteractive,
          );
          if (receipt !== undefined) {
            clipboardReceipt = {
              copied: receipt.copied,
              providers: [
                ...new Set([...(clipboardReceipt?.providers ?? []), ...receipt.providers]),
              ],
            };
          }
          await presentation.detail(
            'waiting for the other session to run /konclave connect <token-or-uri>',
          );
          status = await completeAccountTrustedPairing(
            client,
            created.pairing,
            presentation,
            commandDeadline,
            nowUnixMilliseconds,
            sleep,
          );
        } else if (/^resume(?:\s|$)/iu.test(argumentsText)) {
          const parts = parseCommandArguments(argumentsText);
          requireArgumentCount(parts, 2, 2, '/konclave connect resume <pairing>');
          if (parts[0]?.toLowerCase() !== 'resume') {
            throw new Error('usage: /konclave connect resume <pairing>');
          }
          const pairingId = requireHexIdentifier(
            parts[1],
            pairingIdCharacters,
            'pairing identifier',
          );
          status = parsePairingStatus(
            await client.request('get_pairing_status', { pairing_id: pairingId }),
          );
          if (status.pairingId !== pairingId) {
            throw new Error('the resumed pairing identity is malformed');
          }
          if (status.requestedRole !== 'member' || status.grantedRole === 'administrator') {
            throw new Error('connect resumes only member pairing requests');
          }
          await presentation.write(`pairing ${pairingId} (same-account trust): resuming`);
          status = await completeAccountTrustedPairing(
            client,
            status,
            presentation,
            commandDeadline,
            nowUnixMilliseconds,
            sleep,
          );
        } else {
          const shortCode = argumentsText.trim();
          if (/^[0-9]{6}$/u.test(shortCode)) {
            const claimed = parseShortCodePairingStatus(
              await client.request('claim_short_code_pairing', { code: shortCode }),
            );
            await presentation.write(
              `short-code verification ${claimed.attemptId}: code accepted for OPAQUE; no authority granted`,
            );
            await presentation.detail(`status: /konclave verification ${claimed.attemptId}`);
            await presentation.detail(`cancel: /konclave cancel-verification ${claimed.attemptId}`);
            const verification = await waitForShortCodeSas(
              client,
              claimed,
              presentation,
              commandDeadline,
              nowUnixMilliseconds,
              sleep,
            );
            await renderShortCodeVerification(presentation, verification);
            return;
          }
          if (
            dependencies.discovery !== undefined &&
            !/^konclave:/iu.test(shortCode) &&
            !isPairingHandoff(shortCode) &&
            (await registerSession(client, dependencies.discovery)) === 'registered'
          ) {
            await requireAccountTrusted(client);
            await connectLocalSession(shortCode, commandDeadline);
            return;
          }
          const handoff = requirePairingHandoff(shortCode);
          const redeemed = parsePairingStatus(
            await client.request('redeem_pairing_rendezvous', { token: handoff.token }),
          );
          if (redeemed.requestedRole !== 'member') {
            throw new Error('connect accepts only member pairing requests');
          }
          await presentation.detail(
            'approval policy: AccountTrusted capability possession; no independent identity verification',
          );
          await presentation.detail(`pairing: ${redeemed.pairingId}`);
          await presentation.detail(`recovery: /konclave pairing ${redeemed.pairingId}`);
          await presentation.detail(`cancel: /konclave cancel ${redeemed.pairingId}`);
          await presentation.write(
            `pairing token accepted: one-time bearer secret; expires ${formatPairingExpiry(redeemed.authorizationDeadlineUnixSeconds)}`,
          );
          if (presentation.mode === 'normal') {
            await presentation.write(
              `pairing ${redeemed.pairingId} (same-account trust): connecting`,
            );
          }
          status = await completeAccountTrustedPairing(
            client,
            redeemed,
            presentation,
            commandDeadline,
            nowUnixMilliseconds,
            sleep,
          );
        }
        if (!status.conversationId) {
          throw new Error('completed pairing is missing its conversation');
        }
        const selection = conversations(await client.request('list_conversations', {}));
        if (!selection.conversationIds.includes(status.conversationId)) {
          throw new Error('completed pairing conversation is unavailable locally');
        }
        await selectActiveConversation(client, status.conversationId);
        if (presentation.mode === 'verbose') {
          await renderPairing(presentation, status);
        }
        await presentation.write(`connected: ${status.conversationId}`);
        await presentation.detail('next: /konclave send -- <message>');
        return;
      }
      case 'pair': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 0, 1, '/konclave pair [member|administrator]');
        const requestedRole = parts[0] ? parseRole(parts[0], 'requested role') : 'member';
        const created = parsePairingCapability(
          await client.request('create_pairing_capability', {
            requested_role: requestedRole,
          }),
        );
        await renderPairing(presentation, created.pairing);
        await presentation.write(
          presentation.mode === 'normal'
            ? 'capability:'
            : 'capability (ephemeral; copy the next line now):',
        );
        await presentation.write(created.capability, { ephemeral: true });
        await presentation.detail('next: run /konclave join <capability> in the other session');
        return;
      }
      case 'join': {
        const capability = requirePairingCapability(argumentsText);
        const status = parsePairingStatus(
          await client.request('redeem_pairing_capability', { capability }),
        );
        await renderPairing(presentation, status);
        await presentation.write(
          `next: verify the joiner device, run /konclave use <conversation> or /konclave new, then /konclave approve ${status.pairingId}`,
        );
        return;
      }
      case 'service': {
        const parts = parseCommandArguments(argumentsText);
        if (parts[0] === 'channels') {
          requireArgumentCount(parts, 1, 2, '/konclave service channels [after-conversation]');
          const after =
            parts[1] === undefined
              ? undefined
              : requireHexIdentifier(parts[1], conversationIdCharacters, 'after conversation');
          const page = parseRequestServiceChannels(
            await client.request('list_request_service_channels', {
              limit: 10,
              ...(after === undefined ? {} : { after_conversation_id: after }),
            }),
          );
          if (page.nextAfter !== undefined && after !== undefined && page.nextAfter <= after) {
            throw new Error('the local service channel continuation did not advance');
          }
          for (const channel of page.channels) {
            await presentation.write(`request-service channel: ${channel.conversationId}`);
            await presentation.write(`operator: ${channel.operatorDeviceId}`);
            await presentation.write(
              `requester: ${channel.requesterDeviceId}; enrolled: ${channel.requesterEnrolled ? 'yes' : 'no'}`,
            );
          }
          if (page.channels.length === 0) {
            await presentation.write(
              page.nextAfter === undefined
                ? 'request-service channels: none in this page'
                : 'request-service channels: none in this bounded scan; more conversations remain',
            );
          }
          if (page.nextAfter !== undefined) {
            await presentation.write(`next: /konclave service channels ${page.nextAfter}`);
          }
          return;
        }
        if (parts[0] === 'inbox') {
          const { conversationId, remainingIdentifiers } = await resolveConversationArguments(
            client,
            parts.slice(1),
            0,
            1,
            '/konclave service inbox [conversation] [after-cursor]',
          );
          const after =
            remainingIdentifiers[0] === undefined ? 0 : parseCursor(remainingIdentifiers[0]);
          const page = parseMessageList(
            await client.request('read_request_service_inbox', {
              conversation_id: conversationId,
              after_cursor: after,
              order: 'asc',
              limit: 10,
            }),
          );
          if (
            page.messages.length > 10 ||
            page.messages.some(
              (message) =>
                message.content.kind !== 'directed-request' ||
                message.direction !== 'inbound' ||
                message.cursor <= after,
            ) ||
            (page.hasMore && (page.nextCursor === undefined || page.nextCursor <= after))
          ) {
            throw new Error('the local service inbox page is malformed');
          }
          for (const message of page.messages) {
            await presentation.write(
              `request ${message.messageId}: sender ${message.senderDeviceId}; cursor ${message.cursor}`,
            );
            await presentation.write(
              `${displayMessageTimestamp(message.sentAtUnixMilliseconds)} ${displayMessageContent(message)}`,
              { ephemeral: true },
            );
          }
          if (page.messages.length === 0) {
            await presentation.write(
              page.hasMore
                ? 'inbox: no unreplied requests in this bounded scan; more history remains'
                : 'inbox: no unreplied requests',
            );
          }
          if (page.hasMore && page.nextCursor !== undefined) {
            await presentation.write(
              `next: /konclave service inbox ${conversationId} ${page.nextCursor}`,
            );
          }
          await presentation.write(
            'Inspection grants no work authority; replies require a locally authorized request turn.',
          );
          return;
        }
        const usage = '/konclave service create <requester-device>';
        requireArgumentCount(parts, 2, 2, usage);
        if (parts[0] !== 'create') {
          throw new Error(`usage: ${usage}`);
        }
        const requester = requireHexIdentifier(parts[1], deviceIdCharacters, 'requester device');
        const conversationId = parseConversation(
          await client.request('create_request_service_channel', {
            requester_device_id: requester,
          }),
        );
        await selectActiveConversation(client, conversationId);
        await presentation.write(`request-service channel created: ${conversationId}`);
        await presentation.write(`expected requester: ${requester}`);
        await presentation.write(
          'requester initiates; operator replies only to an authorized original request. Enrollment grants no work authority.',
        );
        await presentation.detail(
          'next: enroll the expected requester as member using the existing explicit pairing approval',
        );
        return;
      }
      case 'new': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 0, 1, '/konclave new [alias]');
        if (parts.length === 0) {
          const conversationId = parseConversation(await client.request('create_conversation', {}));
          await presentation.write(`conversation created: ${conversationId}`);
          await presentation.detail(
            'conversation created durably; it remains if the pending pairing is abandoned',
          );
          await presentation.detail(
            'next: use this conversation when approving an inviter-side pairing or sending a message',
          );
          return;
        }
        const alias = parseTrustedDeviceAlias(parts[0] ?? '');
        const commandDeadline = nowUnixMilliseconds() + maxConnectWaitMilliseconds;
        const started = parseRepeatPairingStatus(
          await client.request(trustedDeviceOperations.startRepeatPairing, { alias }),
        );
        const completed = await completeRepeatPairing(
          client,
          started,
          alias,
          presentation,
          commandDeadline,
          nowUnixMilliseconds,
          sleep,
        );
        await selectActiveConversation(client, completed.conversationId);
        await presentation.write(`connected ${alias}: ${completed.conversationId}`);
        await presentation.detail('next: /konclave send -- <message>');
        return;
      }
      case 'repeat': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave repeat <operation>');
        const operationId = requireHexIdentifier(
          parts[0],
          repeatPairingOperationIdCharacters,
          'repeat-pairing operation identifier',
        );
        const status = parseRepeatPairingStatus(
          await client.request(trustedDeviceOperations.getRepeatPairingStatus, {
            operation_id: operationId,
          }),
        );
        if (status.operationId !== operationId) {
          throw new Error('the local service returned another repeat-pairing operation');
        }
        const completed = await completeRepeatPairing(
          client,
          status,
          undefined,
          presentation,
          nowUnixMilliseconds() + maxConnectWaitMilliseconds,
          nowUnixMilliseconds,
          sleep,
        );
        await selectActiveConversation(client, completed.conversationId);
        await presentation.write(`connected: ${completed.conversationId}`);
        return;
      }
      case 'cancel-repeat': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave cancel-repeat <operation>');
        const operationId = requireHexIdentifier(
          parts[0],
          repeatPairingOperationIdCharacters,
          'repeat-pairing operation identifier',
        );
        const status = parseRepeatPairingStatus(
          await client.request(trustedDeviceOperations.cancelRepeatPairing, {
            operation_id: operationId,
          }),
        );
        if (status.operationId !== operationId) {
          throw new Error('the local service cancelled another repeat-pairing operation');
        }
        await renderRepeatPairing(presentation, undefined, status);
        return;
      }
      case 'pairing': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave pairing <pairing>');
        const pairingId = requireHexIdentifier(parts[0], pairingIdCharacters, 'pairing identifier');
        await renderPairing(
          presentation,
          parsePairingStatus(await client.request('get_pairing_status', { pairing_id: pairingId })),
        );
        return;
      }
      case 'verification': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave verification <attempt>');
        const attemptId = requireHexIdentifier(
          parts[0],
          shortCodeAttemptIdCharacters,
          'short-code attempt identifier',
        );
        await renderShortCodeVerification(
          presentation,
          parseShortCodePairingStatus(
            await client.request('get_short_code_pairing_status', { attempt_id: attemptId }),
          ),
        );
        return;
      }
      case 'verify': {
        await requireAccountTrusted(client);
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 3, 3, '/konclave verify <attempt> <peer> <sas>');
        const attemptId = requireHexIdentifier(
          parts[0],
          shortCodeAttemptIdCharacters,
          'short-code attempt identifier',
        );
        const peerDeviceId = requireHexIdentifier(
          parts[1],
          deviceIdCharacters,
          'peer device identifier',
        );
        const sas = requiredShortCode(parts[2], 'short authentication string');
        let verification = parseShortCodePairingStatus(
          await client.request(verificationOperations.confirmShortCodePairing, {
            attempt_id: attemptId,
            peer_device_id: peerDeviceId,
            sas,
          }),
        );
        if (
          verification.attemptId !== attemptId ||
          verification.peerDeviceId !== peerDeviceId ||
          verification.sas !== sas ||
          !verification.localConfirmed
        ) {
          throw new Error('the local service confirmed different short-code values');
        }
        await presentation.write(
          `verification ${attemptId}: confirmed locally; waiting for the peer's exact confirmation`,
        );
        const commandDeadline = nowUnixMilliseconds() + maxConnectWaitMilliseconds;
        verification = await waitForShortCodePairing(
          client,
          verification,
          presentation,
          commandDeadline,
          nowUnixMilliseconds,
          sleep,
        );
        const pairingId = verification.pairingId;
        if (pairingId === undefined) {
          throw new Error('confirmed short-code verification is missing its pairing');
        }
        let connected = parsePairingStatus(
          await client.request('get_pairing_status', { pairing_id: pairingId }),
        );
        connected = await completeAccountTrustedPairing(
          client,
          connected,
          presentation,
          commandDeadline,
          nowUnixMilliseconds,
          sleep,
        );
        if (!connected.conversationId) {
          throw new Error('completed pairing is missing its conversation');
        }
        const selection = conversations(await client.request('list_conversations', {}));
        if (!selection.conversationIds.includes(connected.conversationId)) {
          throw new Error('completed pairing conversation is unavailable locally');
        }
        await selectActiveConversation(client, connected.conversationId);
        if (presentation.mode === 'verbose') {
          await renderPairing(presentation, connected);
        }
        await presentation.write(`connected: ${connected.conversationId}`);
        await presentation.detail('next: /konclave send -- <message>');
        return;
      }
      case 'approve': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(
          parts,
          1,
          4,
          '/konclave approve <pairing> [conversation] [role] | <pairing> <inviter> <conversation> <role>',
        );
        const pairingId = requireHexIdentifier(parts[0], pairingIdCharacters, 'pairing identifier');
        const status = parsePairingStatus(
          await client.request('get_pairing_status', { pairing_id: pairingId }),
        );
        let approved: PairingStatus;
        if (status.localRole === 'inviter') {
          if (status.phase !== 'inviter_awaiting_authorization') {
            throw new Error(`pairing cannot be approved in phase ${status.phase}`);
          }
          const { conversationId, remainingIdentifiers } = await resolveConversationArguments(
            client,
            parts.slice(1),
            0,
            1,
            '/konclave approve <pairing> [conversation] [member|administrator]',
          );
          const grantedRole = remainingIdentifiers[0]
            ? parseRole(remainingIdentifiers[0], 'granted role')
            : 'member';
          if (status.requestedRole === 'member' && grantedRole === 'administrator') {
            throw new Error('a member request cannot be elevated to administrator');
          }
          approved = parsePairingStatus(
            await client.request('authorize_pairing_joiner', {
              pairing_id: pairingId,
              conversation_id: conversationId,
              granted_role: grantedRole,
            }),
          );
        } else {
          requireArgumentCount(
            parts,
            4,
            4,
            '/konclave approve <pairing> <inviter> <conversation> <role>',
          );
          if (status.phase !== 'joiner_awaiting_inviter_authorization') {
            throw new Error(`pairing cannot be approved in phase ${status.phase}`);
          }
          if (!status.inviterDeviceId || !status.conversationId || !status.grantedRole) {
            throw new Error('the pairing is missing inviter authorization details');
          }
          const inviterDeviceId = requireHexIdentifier(
            parts[1],
            deviceIdCharacters,
            'inviter device identifier',
          );
          const conversationId = requireHexIdentifier(
            parts[2],
            conversationIdCharacters,
            'conversation identifier',
          );
          const grantedRole = parseRole(parts[3], 'granted role');
          if (
            inviterDeviceId !== status.inviterDeviceId ||
            conversationId !== status.conversationId ||
            grantedRole !== status.grantedRole
          ) {
            throw new Error('approval values do not match the authenticated pairing state');
          }
          approved = parsePairingStatus(
            await client.request('authorize_pairing_inviter', {
              pairing_id: pairingId,
              inviter_device_id: inviterDeviceId,
              conversation_id: conversationId,
              granted_role: grantedRole,
            }),
          );
        }
        await renderPairing(presentation, approved);
        await presentation.write(`next: run /konclave sync ${pairingId} in both sessions`);
        return;
      }
      case 'sync': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave sync <pairing>');
        const pairingId = requireHexIdentifier(parts[0], pairingIdCharacters, 'pairing identifier');
        const synced = parsePairingSync(
          await client.request('sync_pairing', { pairing_id: pairingId }),
        );
        await presentation.detail(`processed pairing records: ${synced.processedRecords}`);
        await renderPairing(presentation, synced.pairing);
        return;
      }
      case 'cancel': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave cancel <pairing>');
        const pairingId = requireHexIdentifier(parts[0], pairingIdCharacters, 'pairing identifier');
        await renderPairing(
          presentation,
          parsePairingStatus(await client.request('cancel_pairing', { pairing_id: pairingId })),
        );
        return;
      }
      case 'cancel-verification': {
        const parts = parseCommandArguments(argumentsText);
        requireArgumentCount(parts, 1, 1, '/konclave cancel-verification <attempt>');
        const attemptId = requireHexIdentifier(
          parts[0],
          shortCodeAttemptIdCharacters,
          'short-code attempt identifier',
        );
        const status = parseShortCodePairingStatus(
          await client.request('cancel_short_code_pairing', { attempt_id: attemptId }),
        );
        if (status.attemptId !== attemptId || status.phase !== 'cancelled') {
          throw new Error('the local service short-code cancellation is malformed');
        }
        await presentation.write(`verification ${attemptId}: cancelled`);
        return;
      }
      case 'send':
      case 'reply': {
        const isReply = subcommand === 'reply';
        const usage = isReply
          ? '/konclave reply [conversation] <reply-to> [message-id] -- <text>'
          : '/konclave send [conversation] [message-id] -- <text>';
        const parsed = parseDelimitedMessage(
          argumentsText,
          isReply ? 1 : 0,
          isReply ? 3 : 2,
          usage,
        );
        const { conversationId, remainingIdentifiers, explicitlySelectedConversation } =
          await resolveConversationArguments(
            client,
            parsed.identifiers,
            isReply ? 1 : 0,
            isReply ? 2 : 1,
            usage,
          );
        const suppliedMessageId = remainingIdentifiers[isReply ? 1 : 0];
        const replyToMessageId = isReply
          ? requireHexIdentifier(
              remainingIdentifiers[0],
              messageIdCharacters,
              'reply-to message identifier',
            )
          : undefined;
        const messageId = suppliedMessageId
          ? requireHexIdentifier(suppliedMessageId, messageIdCharacters, 'message identifier')
          : randomBytes(16).toString('hex');
        const payload: Record<string, unknown> = {
          conversation_id: conversationId,
          message_id: messageId,
          text: parsed.text,
        };
        if (replyToMessageId) {
          payload.reply_to_message_id = replyToMessageId;
        }
        if (presentation.mode === 'normal') {
          await presentation.write(`message ${messageId}: sending; reuse this identifier to retry`);
        } else {
          await presentation.write(`message id: ${messageId}`);
          await presentation.write(
            `retry: /konclave ${subcommand} ${conversationId}${replyToMessageId ? ` ${replyToMessageId}` : ''} ${messageId} -- <same text>`,
          );
        }
        const sent = parseSentMessage(
          await client.request('send_message', payload, {
            requestId: messageRequestId(messageId),
          }),
        );
        if (sent.conversationId !== conversationId || sent.messageId !== messageId) {
          throw new Error('the local service sent-message identity does not match the request');
        }
        if (explicitlySelectedConversation) {
          await selectActiveConversation(client, conversationId);
        }
        if (presentation.mode === 'normal') {
          await presentation.write(
            `sent ${sent.messageId}: conversation ${sent.conversationId}; cursor ${sent.cursor}`,
          );
        } else {
          await presentation.write(`conversation: ${sent.conversationId}`);
          await presentation.write(`relay cursor: ${sent.cursor}`);
        }
        return;
      }
      case 'request': {
        const usage =
          '/konclave request [conversation] [target-device] [message-id] [--to <device>] -- <text>';
        const parsed = parseDirectedRequestArguments(argumentsText, usage);
        const { conversationId, remainingIdentifiers, explicitlySelectedConversation } =
          await resolveConversationArguments(client, parsed.identifiers, 0, 2, usage);
        const positionalTarget =
          remainingIdentifiers[0]?.length === deviceIdCharacters
            ? requireHexIdentifier(
                remainingIdentifiers[0],
                deviceIdCharacters,
                'target device identifier',
              )
            : undefined;
        if (parsed.targetDeviceId !== undefined && positionalTarget !== undefined) {
          throw new Error('--to cannot be combined with a positional target');
        }
        const targetDeviceId = parsed.targetDeviceId ?? positionalTarget;
        const suppliedMessageId = remainingIdentifiers[positionalTarget ? 1 : 0];
        if (remainingIdentifiers.length === 2 && !positionalTarget) {
          throw new Error(usage);
        }
        const messageId = suppliedMessageId
          ? requireHexIdentifier(suppliedMessageId, messageIdCharacters, 'message identifier')
          : randomBytes(16).toString('hex');
        if (presentation.mode === 'normal') {
          await presentation.write(`request ${messageId}: sending; reuse this identifier to retry`);
        } else {
          await presentation.write(`request id: ${messageId}`);
          await presentation.write(
            `retry: /konclave request ${conversationId}${targetDeviceId ? ` ${targetDeviceId}` : ''} ${messageId} -- <same text>`,
          );
        }
        const payload: Record<string, unknown> = {
          conversation_id: conversationId,
          message_id: messageId,
          text: parsed.text,
        };
        if (targetDeviceId) {
          payload.target_device_id = targetDeviceId;
        }
        const sent = parseSentMessage(
          await client.request('send_directed_request', payload, {
            requestId: messageRequestId(messageId),
          }),
        );
        if (sent.conversationId !== conversationId || sent.messageId !== messageId) {
          throw new Error('the local service sent-request identity does not match the request');
        }
        if (explicitlySelectedConversation) {
          await selectActiveConversation(client, conversationId);
        }
        await presentation.write(
          `requested ${sent.messageId}: conversation ${sent.conversationId}; cursor ${sent.cursor}`,
        );
        return;
      }
      case 'messages': {
        const options = parseHistoryArguments(argumentsText);
        const { conversationId, remainingIdentifiers } = await resolveConversationArguments(
          client,
          options.identifiers,
          0,
          1,
          '/konclave messages [conversation] [after-cursor]',
        );
        const afterCursor = remainingIdentifiers[0] ? parseCursor(remainingIdentifiers[0]) : 0;
        if (options.beforeCursor !== undefined && options.beforeCursor <= afterCursor) {
          throw new Error('before-cursor must be greater than after-cursor');
        }
        const payload: Record<string, unknown> = {
          conversation_id: conversationId,
          after_cursor: afterCursor,
          order: options.order,
          limit: maxDisplayedMessages,
        };
        if (options.beforeCursor !== undefined) {
          payload.before_cursor = options.beforeCursor;
        }
        if (options.since) {
          payload.since_unix_milliseconds = options.since.unixMilliseconds;
        }
        if (options.until) {
          payload.until_unix_milliseconds = options.until.unixMilliseconds;
        }
        const synced = parseMessageList(
          await client.request('sync_messages', { conversation_id: conversationId }),
        );
        const history = parseMessageList(await client.request('read_messages', payload));
        if (
          history.hasMore &&
          (history.nextCursor === undefined ||
            history.nextCursor <= afterCursor ||
            (options.beforeCursor !== undefined && history.nextCursor >= options.beforeCursor))
        ) {
          throw new Error(
            'the local service history continuation is missing or outside the bounds',
          );
        }
        await presentation.detail(
          `synced messages: ${synced.messages.length}, more available: ${synced.hasMore ? 'yes' : 'no'}`,
        );
        if (history.messages.length === 0) {
          await presentation.write(
            history.hasMore
              ? 'messages: none matched in this bounded scan; more history remains to scan'
              : 'messages: none within the requested bounds',
          );
        }
        for (const message of history.messages) {
          await presentation.detail(
            `message ${message.messageId}: ${message.direction}, sender ${message.senderDeviceId}, cursor ${message.cursor}, duplicate ${message.duplicate ? 'yes' : 'no'}`,
          );
          await presentation.write(
            `${displayMessageTimestamp(message.sentAtUnixMilliseconds)} ${displayMessageContent(message)}`,
            { ephemeral: true },
          );
        }
        if (history.messages.length > 0) {
          await presentation.write(`messages: ${history.messages.length}; order ${options.order}`);
        }
        if (history.hasMore && history.nextCursor !== undefined) {
          const continuation = ['/konclave messages', conversationId];
          const lowerCursor = options.order === 'asc' ? history.nextCursor : afterCursor;
          if (lowerCursor > 0) {
            continuation.push(String(lowerCursor));
          }
          continuation.push('--order', options.order);
          const upperCursor = options.order === 'desc' ? history.nextCursor : options.beforeCursor;
          if (upperCursor !== undefined) {
            continuation.push('--before-cursor', String(upperCursor));
          }
          if (options.since) {
            continuation.push('--since', options.since.utc);
          }
          if (options.until) {
            continuation.push('--until', options.until.utc);
          }
          await presentation.write('more history remains to scan');
          await presentation.write(`next: ${continuation.join(' ')}`);
        }
        return;
      }
      case 'use': {
        const conversation = parseConversationArgument(
          argumentsText,
          '/konclave use <conversation>',
        );
        await selectActiveConversation(client, conversation);
        await presentation.write(`active conversation selected: ${conversation}`);
        return;
      }
      case 'mute':
      case 'unmute': {
        const { conversationId } = await resolveConversationArguments(
          client,
          parseCommandArguments(argumentsText),
          0,
          0,
          `/konclave ${subcommand} [conversation]`,
        );
        await client.request('set_auto_delivery', {
          conversation_id: conversationId,
          enabled: subcommand === 'unmute',
        });
        await presentation.write(
          `automatic delivery ${subcommand === 'unmute' ? 'resumed' : 'muted'} for ${bounded(conversationId)}`,
        );
        return;
      }
      case 'wake': {
        const usage = '/konclave wake [conversation] [requests|all]';
        const { conversationId, remainingIdentifiers } = await resolveConversationArguments(
          client,
          parseCommandArguments(argumentsText),
          0,
          1,
          usage,
        );
        const requested = remainingIdentifiers[0];
        if (requested !== undefined && requested !== 'requests' && requested !== 'all') {
          throw new Error(`usage: ${usage}`);
        }
        const result = await client.request(
          requested === undefined ? wakeOperations.get : wakeOperations.set,
          requested === undefined
            ? { conversation_id: conversationId }
            : { conversation_id: conversationId, wake: requested },
        );
        const wake = isRecord(result) ? result.wake : undefined;
        if (wake !== 'requests' && wake !== 'all') {
          throw new Error('the local service wake mode is malformed');
        }
        await presentation.write(
          `wake for ${bounded(conversationId)}: ${wake}` +
            (wake === 'all'
              ? ' (every message adds a notification with no reply or work authority)'
              : ' (only policy-authorized requests start turns)'),
        );
        return;
      }
      case 'policy':
        await runPolicy(argumentsText);
        return;
      default:
        throw new Error(`unknown subcommand: ${bounded(subcommand, 24)}`);
    }
  };

  return [
    {
      name: 'konclave',
      description: 'Konclave deterministic pairing, messaging, and profile operations.',
      async handler(context) {
        try {
          await run(context.args ?? '');
        } catch (error) {
          // A failure is rendered as a bounded line rather than thrown into the
          // session, so a command never becomes an error turn for the model.
          const diagnostic = localFailureDiagnostic(error);
          await output.write(
            diagnostic
              ? formatLocalFailure(diagnostic)
              : error instanceof LocalServiceError
                ? `konclave: ${error.operation} failed (${error.code})`
                : `konclave: ${boundedMessage(error instanceof Error ? error.message : 'failed')}`,
          );
          dependencies.onFailure?.(error);
        }
      },
    },
  ];
}
