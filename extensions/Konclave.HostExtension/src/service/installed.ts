import type { LocalServiceClient } from './client.js';
import { connectLocalService } from './client.js';
import {
  readIssuerSigningSeed,
  resolveLocalServiceConfig,
  ServiceConfigurationError,
  type LocalServiceRuntimeConfig,
} from './config.js';
import { privateKeyFromSeedAndZeroize } from './keys.js';
import { assertCanonicalProfile, type HarnessKind } from './transcript.js';
import { requestNativeUserPresence } from './user-presence.js';

const genericIntegrationLabelPattern = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/u;
const ephemeralProfilePattern = /^generic-[0-9a-f]{24}$/u;
const installedStartupDeadlineMilliseconds = 2_000;

/** Whether a Generic profile is an explicit continuity alias or an isolated session. */
export type GenericProfileMode = 'durable' | 'ephemeral';

/** Self-declared Generic integration metadata that never becomes authorization evidence. */
export interface GenericClientIdentity {
  readonly profile: string;
  readonly profileMode: GenericProfileMode;
  readonly integrationLabel: string;
}

/** Finite caller-correctable failure in Generic identity metadata. */
export class GenericClientIdentityError extends Error {
  readonly code: 'invalid_arguments' | 'paved_profile_reserved' | 'ephemeral_profile_invalid';

  constructor(code: 'invalid_arguments' | 'paved_profile_reserved' | 'ephemeral_profile_invalid') {
    super(code);
    this.name = 'GenericClientIdentityError';
    this.code = code;
  }
}

/**
 * Validates Generic metadata before configuration, key, or service access.
 *
 * @throws {GenericClientIdentityError} When the label, profile, or mode is invalid.
 */
export function validateGenericClientIdentity(
  identity: GenericClientIdentity,
): GenericClientIdentity {
  if (typeof identity !== 'object' || identity === null) {
    throw new GenericClientIdentityError('invalid_arguments');
  }
  const profile: unknown = identity.profile;
  const profileMode: unknown = identity.profileMode;
  const integrationLabel: unknown = identity.integrationLabel;
  if (
    typeof profile !== 'string' ||
    typeof integrationLabel !== 'string' ||
    (profileMode !== 'durable' && profileMode !== 'ephemeral') ||
    !genericIntegrationLabelPattern.test(integrationLabel)
  ) {
    throw new GenericClientIdentityError('invalid_arguments');
  }
  try {
    assertCanonicalProfile(profile);
  } catch {
    throw new GenericClientIdentityError('invalid_arguments');
  }
  if (profile.startsWith('session-')) {
    throw new GenericClientIdentityError('paved_profile_reserved');
  }
  if (profileMode === 'ephemeral' && !ephemeralProfilePattern.test(profile)) {
    throw new GenericClientIdentityError('ephemeral_profile_invalid');
  }
  return { profile, profileMode, integrationLabel };
}

/**
 * Connects one profile to the installed shared service.
 *
 * The installer-protected sidecar supplies the endpoint, registered issuer, policy
 * and pinned service key. The configured evidence flow must be satisfiable; there
 * is no process-launch or weaker-policy fallback.
 */
export async function connectInstalledService(
  environment: Readonly<Record<string, string | undefined>>,
  moduleDir: string,
  profile: string,
  platform: NodeJS.Platform = process.platform,
): Promise<LocalServiceClient> {
  return connectInstalledHarnessService(environment, moduleDir, profile, 'copilot', platform);
}

/**
 * Connects one Claude Code session profile to the installed shared service.
 *
 * Uses the same installer-protected configuration and evidence selection as Copilot;
 * only the grant's harness metadata differs.
 */
export async function connectInstalledClaudeCodeService(
  environment: Readonly<Record<string, string | undefined>>,
  moduleDir: string,
  profile: string,
  platform: NodeJS.Platform = process.platform,
): Promise<LocalServiceClient> {
  return connectInstalledHarnessService(environment, moduleDir, profile, 'claude-code', platform);
}

/**
 * Connects an otherwise unsupported harness using the installed evidence policy.
 *
 * AccountTrusted uses account evidence; supported Windows UserPresence policy uses
 * the installed native ceremony helper. Missing or unsupported evidence rejects the
 * connection instead of downgrading. The label is integration metadata, not harness
 * attestation. The caller owns the returned client's lifecycle and closes it.
 * Select the installation and identity.profile independently; Generic is not fallback
 * authorization for a denied supported Copilot path. Retire before closing, and keep
 * cleanup failures separate from the application outcome: cleanup is not rollback.
 *
 * @see [Checked installed-client example](../../tests/examples/installed-client.ts)
 * @see [Profile selection and lifecycle](../../../../docs/integrations/typescript-client.md)
 */
export async function connectInstalledGenericService(
  environment: Readonly<Record<string, string | undefined>>,
  moduleDir: string,
  identity: GenericClientIdentity,
  platform: NodeJS.Platform = process.platform,
): Promise<LocalServiceClient> {
  const validated = validateGenericClientIdentity(identity);
  return connectInstalledHarnessService(
    environment,
    moduleDir,
    validated.profile,
    'generic',
    platform,
  );
}

async function connectInstalledHarnessService(
  environment: Readonly<Record<string, string | undefined>>,
  moduleDir: string,
  profile: string,
  harness: HarnessKind,
  platform: NodeJS.Platform,
): Promise<LocalServiceClient> {
  const config = resolveLocalServiceConfig(environment, moduleDir, platform);
  const signingKey = privateKeyFromSeedAndZeroize(
    readIssuerSigningSeed(config.issuerKeyFile, platform),
  );
  const grantEvidence = selectGrantEvidence(config.authorizationPolicy, platform);
  let requestUserPresence: ((request: unknown) => Promise<Record<string, unknown>>) | undefined;
  if (grantEvidence === 'user_presence') {
    const userPresenceHelper = config.userPresenceHelper;
    if (userPresenceHelper === undefined) {
      throw new ServiceConfigurationError(
        'Konclave user-presence helper is not installed.',
        'required_evidence_unavailable',
      );
    }
    requestUserPresence = (request) =>
      requestNativeUserPresence(userPresenceHelper, request, platform);
  }
  return connectLocalService({
    endpoint: config.endpoint,
    issuerKeyId: config.issuerKeyId,
    issuerKeyVersion: config.issuerKeyVersion,
    signingKey,
    serviceKey: config.serviceKey,
    harness,
    profile,
    grantEvidence,
    grantDeadlineMs: grantEvidence === 'user_presence' ? 180_000 : undefined,
    startupDeadlineMs: installedStartupDeadlineMilliseconds,
    requestUserPresence,
  });
}

/** Selects the strongest grant flow this client can satisfy without downgrading policy. */
export function selectGrantEvidence(
  policy: LocalServiceRuntimeConfig['authorizationPolicy'],
  platform: NodeJS.Platform,
): 'account_trusted' | 'user_presence' {
  if (
    policy.acceptedEvidence.some((clause) => clause.length === 1 && clause[0] === 'account_trusted')
  ) {
    return 'account_trusted';
  }
  const userPresence = policy.acceptedEvidence.some(
    (clause) =>
      clause.includes('user_presence') &&
      clause.every((kind) => kind === 'account_trusted' || kind === 'user_presence'),
  );
  if (userPresence && platform === 'win32') {
    return 'user_presence';
  }
  throw new ServiceConfigurationError(
    'Konclave authorization policy requires unavailable evidence.',
    'required_evidence_unavailable',
  );
}
