import type { LocalServiceClient } from './client.js';
import { createKonclaveCommands, type CommandDependencies } from './commands.js';
import {
  pendingOffers,
  registerSession,
  type DiscoveryIdentity,
  type DiscoveryOffer,
} from './discovery.js';
import { discoveryOperations } from './operations.js';

const defaultPollMilliseconds = 5_000;

export interface DiscoveryRuntimeOptions {
  readonly client: LocalServiceClient;
  readonly identity: DiscoveryIdentity;
  /** Completes one offer that `local-auto-accept` covers, as `/konclave offers accept` does. */
  readonly accept: (offer: DiscoveryOffer) => Promise<void>;
  /** Tells the operator about an offer that needs an explicit accept. */
  readonly announce: (offer: DiscoveryOffer) => void;
  readonly reportError: (message: string) => void;
  readonly pollMilliseconds?: number;
}

/** The operator line for an offer that waits for an explicit accept. */
export function describeOffer(offer: DiscoveryOffer): string {
  return `konclave: ${offer.from.label} (${offer.from.harness}) offered to connect; accept with /konclave offers accept ${offer.offerId}`;
}

/**
 * Runs one deterministic command outside a prompt, writing to the given output, and
 * rejects when the command failed.
 */
export async function runDiscoveryCommand(
  dependencies: CommandDependencies,
  commandArgs: string,
): Promise<void> {
  let failure: { readonly error: unknown } | undefined;
  const [command] = createKonclaveCommands({
    ...dependencies,
    onFailure: (error) => {
      failure = { error };
    },
  });
  await command?.handler({
    args: commandArgs,
    command: `/konclave ${commandArgs}`,
    commandName: 'konclave',
    sessionId: '',
  });
  if (failure !== undefined) {
    throw failure.error instanceof Error ? failure.error : new Error('the command failed');
  }
}

export interface DiscoveryRuntime {
  markActive(): void;
  markIdle(): void;
  /** Runs one registration and offer pass; the timer calls this, tests may too. */
  tick(): Promise<void>;
  stop(): void;
}

/**
 * Keeps this session listed while it runs and answers its connection offers.
 *
 * Each pass registers again, which keeps the roster handle and recovers an entry lost
 * with a reopened connection. Offers the service marks `accept` are completed once
 * each under this session's own grant; others are announced once and wait for the
 * operator. The busy or idle state follows the session's own turns.
 */
export function startDiscoveryRuntime(options: DiscoveryRuntimeOptions): DiscoveryRuntime {
  const handled = new Set<string>();
  const reported = new Set<string>();
  let state: 'busy' | 'idle' = 'idle';
  let registered = false;
  let stopped = false;
  let failedThisPass = false;
  let running: Promise<void> | null = null;

  const report = (message: string) => {
    failedThisPass = true;
    if (!reported.has(message)) {
      reported.add(message);
      options.reportError(message);
    }
  };
  const describe = (error: unknown) => (error instanceof Error ? error.message : 'failed');

  const sendState = async () => {
    try {
      await options.client.request(discoveryOperations.state, { state });
    } catch (error) {
      report(`Konclave discovery state update failed: ${describe(error)}`);
    }
  };

  const pass = async () => {
    failedThisPass = false;
    if (options.identity.label === null) {
      return;
    }
    let outcome;
    try {
      outcome = await registerSession(options.client, options.identity);
    } catch (error) {
      registered = false;
      report(`Konclave discovery registration failed: ${describe(error)}`);
      return;
    }
    registered = outcome === 'registered';
    if (!registered || stopped) {
      return;
    }
    // A registration lost with a reopened connection starts idle again.
    if (state === 'busy') {
      await sendState();
    }
    let offers: DiscoveryOffer[];
    try {
      offers = await pendingOffers(options.client);
    } catch (error) {
      report(`Konclave discovery offers failed: ${describe(error)}`);
      return;
    }
    if (stopped) {
      return;
    }
    const pending = new Set(offers.map((offer) => offer.offerId));
    for (const offerId of handled) {
      if (!pending.has(offerId)) {
        handled.delete(offerId);
      }
    }
    for (const offer of offers) {
      if (stopped || handled.has(offer.offerId)) {
        continue;
      }
      handled.add(offer.offerId);
      if (offer.decision === 'accept') {
        // Completing a pairing can take minutes, so it must not hold up later passes.
        void options.accept(offer).catch((error: unknown) => {
          options.reportError(`Konclave could not accept a local offer: ${describe(error)}`);
          if (!stopped) {
            options.announce(offer);
          }
        });
      } else {
        options.announce(offer);
      }
    }
    if (!failedThisPass) {
      reported.clear();
    }
  };

  const tick = async () => {
    if (stopped) {
      return;
    }
    running ??= pass().finally(() => {
      running = null;
    });
    await running;
  };

  const timer = setInterval(() => {
    void tick();
  }, options.pollMilliseconds ?? defaultPollMilliseconds);
  timer.unref();

  const setState = (next: 'busy' | 'idle') => {
    if (stopped || state === next) {
      return;
    }
    state = next;
    if (registered) {
      void sendState();
    }
  };

  return {
    markActive: () => setState('busy'),
    markIdle: () => setState('idle'),
    tick,
    stop() {
      stopped = true;
      clearInterval(timer);
    },
  };
}
