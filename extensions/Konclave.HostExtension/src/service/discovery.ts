import { basename, resolve } from 'node:path';

import { LocalServiceError, type LocalServiceClient } from './client.js';
import { discoveryOperations } from './operations.js';
import { isRecord, requireHexIdentifier } from './validation.js';

const maxLabelCharacters = 64;
const maxAliasBytes = 32;
const maxRosterSessions = 128;
const maxPendingOffers = 64;
const handleCharacters = 32;
const conversationIdCharacters = 64;

export type DiscoverableHarness = 'copilot' | 'claude-code' | 'codex';

/** One other same-installation session as the roster shows it. */
export interface DiscoveredSession {
  readonly handle: string;
  readonly harness: DiscoverableHarness;
  readonly label: string;
  readonly state: 'busy' | 'idle';
}

/** A pending same-installation connection offer addressed to this session. */
export interface DiscoveryOffer {
  readonly offerId: string;
  readonly from: DiscoveredSession;
  readonly expiresInMilliseconds: number;
  /** `accept` when `local-auto-accept` covers the offering session; never work authority. */
  readonly decision: 'accept' | 'prompt';
}

export type ConnectByLabelResult =
  | {
      readonly status: 'unresolved';
      readonly reason: 'not_found' | 'ambiguous';
      readonly sessions: readonly DiscoveredSession[];
    }
  | { readonly status: 'existing'; readonly conversationId: string; readonly to: DiscoveredSession }
  | {
      readonly status: 'offered';
      readonly offerId: string;
      readonly expiresInMilliseconds: number;
      readonly to: DiscoveredSession;
      /** Non-secret pairing status; the capability never leaves the service. */
      readonly pairing: unknown;
    };

/**
 * How this session appears to other sessions of the installation.
 *
 * A `null` label opts the session out of discovery. The working directory scopes
 * `local-auto-accept` in the service and is never listed to other sessions.
 */
export interface DiscoveryIdentity {
  label: string | null;
  readonly workspace?: string;
}

export type RegistrationOutcome = 'registered' | 'opted_out' | 'unavailable';

/** Normalizes a label the way the service does, or returns null when none remains. */
export function normalizeSessionLabel(value: string): string | null {
  const collapsed = [...value]
    .filter((character) => !/\p{Cc}/u.test(character))
    .join('')
    .split(/\s+/u)
    .filter((part) => part.length > 0)
    .join(' ');
  const label = [...collapsed].slice(0, maxLabelCharacters).join('').trim();
  return label.length === 0 ? null : label;
}

/** The default label: the working directory's name. */
export function defaultSessionLabel(workingDirectory: string | undefined): string | null {
  return workingDirectory ? normalizeSessionLabel(basename(workingDirectory)) : null;
}

/** The roster identity a session starts with: discoverable under its directory's name. */
export function sessionDiscoveryIdentity(workingDirectory: string): DiscoveryIdentity {
  return { label: defaultSessionLabel(workingDirectory), workspace: resolve(workingDirectory) };
}

/**
 * Derives a trusted-device alias from a peer's roster label.
 *
 * Lowercase, each run of characters other than ASCII letters and digits becomes one
 * hyphen, no leading or trailing hyphen, at most 32 bytes.
 */
export function deriveSessionAlias(label: string): string | null {
  const alias = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .slice(0, maxAliasBytes)
    .replace(/-+$/u, '');
  return alias.length === 0 ? null : alias;
}

/**
 * Registers the session in the roster, or removes it when the identity opts out.
 *
 * Registration is repeatable: an identical registration on the same connection keeps
 * its handle, so callers register before each discovery command to recover from a
 * reconnected lane. `unavailable` means discovery is off or the policy does not allow it.
 */
export async function registerSession(
  client: LocalServiceClient,
  identity: DiscoveryIdentity,
): Promise<RegistrationOutcome> {
  try {
    if (identity.label === null) {
      await client.request(discoveryOperations.unregister, {});
      return 'opted_out';
    }
    await client.request(discoveryOperations.register, {
      label: identity.label,
      ...(identity.workspace === undefined ? {} : { workspace: identity.workspace }),
    });
    return 'registered';
  } catch (error) {
    if (error instanceof LocalServiceError && error.code === 'not_authorized') {
      return 'unavailable';
    }
    throw error;
  }
}

export async function listSessions(client: LocalServiceClient): Promise<DiscoveredSession[]> {
  const result = await client.request(discoveryOperations.list, {});
  return parseSessions(isRecord(result) ? result.sessions : undefined);
}

export async function connectByLabel(
  client: LocalServiceClient,
  label: string,
): Promise<ConnectByLabelResult> {
  const result = await client.request(discoveryOperations.connect, { label });
  if (!isRecord(result)) {
    throw malformed();
  }
  switch (result.status) {
    case 'unresolved':
      if (result.reason !== 'not_found' && result.reason !== 'ambiguous') {
        throw malformed();
      }
      return {
        status: 'unresolved',
        reason: result.reason,
        sessions: parseSessions(result.sessions),
      };
    case 'existing':
      return {
        status: 'existing',
        conversationId: requireHexIdentifier(
          result.conversationId,
          conversationIdCharacters,
          'conversation identifier',
        ),
        to: parseSession(result.to),
      };
    case 'offered':
      return {
        status: 'offered',
        offerId: requireHexIdentifier(result.offerId, handleCharacters, 'offer identifier'),
        expiresInMilliseconds: requireMilliseconds(result.expiresInMilliseconds),
        to: parseSession(result.to),
        pairing: result.pairing,
      };
    default:
      throw malformed();
  }
}

export async function pendingOffers(client: LocalServiceClient): Promise<DiscoveryOffer[]> {
  const result = await client.request(discoveryOperations.offers, {});
  const offers = isRecord(result) ? result.offers : undefined;
  if (!Array.isArray(offers) || offers.length > maxPendingOffers) {
    throw malformed();
  }
  return offers.map((offer: unknown) => {
    if (!isRecord(offer) || (offer.decision !== 'accept' && offer.decision !== 'prompt')) {
      throw malformed();
    }
    return {
      offerId: requireHexIdentifier(offer.offerId, handleCharacters, 'offer identifier'),
      from: parseSession(offer.from),
      expiresInMilliseconds: requireMilliseconds(offer.expiresInMilliseconds),
      decision: offer.decision,
    };
  });
}

/** Redeems an offer under this session's own grant; returns the raw pairing status. */
export async function acceptOffer(client: LocalServiceClient, offerId: string): Promise<unknown> {
  return client.request(discoveryOperations.accept, { offerId });
}

export async function declineOffer(client: LocalServiceClient, offerId: string): Promise<void> {
  await client.request(discoveryOperations.decline, { offerId });
}

function parseSessions(value: unknown): DiscoveredSession[] {
  if (!Array.isArray(value) || value.length > maxRosterSessions) {
    throw malformed();
  }
  return value.map(parseSession);
}

function parseSession(value: unknown): DiscoveredSession {
  if (!isRecord(value) || typeof value.label !== 'string') {
    throw malformed();
  }
  const { harness, state } = value;
  if (harness !== 'copilot' && harness !== 'claude-code' && harness !== 'codex') {
    throw malformed();
  }
  if (state !== 'busy' && state !== 'idle') {
    throw malformed();
  }
  const label = value.label;
  const characters = [...label];
  if (
    characters.length === 0 ||
    characters.length > maxLabelCharacters ||
    characters.some((character) => /\p{Cc}/u.test(character))
  ) {
    throw malformed();
  }
  return {
    handle: requireHexIdentifier(value.handle, handleCharacters, 'roster handle'),
    harness,
    label,
    state,
  };
}

function requireMilliseconds(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw malformed();
  }
  return value;
}

function malformed(): Error {
  return new Error('the local service discovery response is malformed');
}
