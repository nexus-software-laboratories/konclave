import { afterEach, describe, expect, it, vi } from 'vitest';

import { LocalServiceError, type LocalServiceClient } from '../src/service/client.js';
import type { DiscoveryOffer } from '../src/service/discovery.js';
import {
  describeOffer,
  runDiscoveryCommand,
  startDiscoveryRuntime,
  type DiscoveryRuntime,
} from '../src/service/discovery-runtime.js';
import { discoveryOperations } from '../src/service/operations.js';

const identity = { label: 'docs', workspace: '/work/docs' } as const;
const peer = { handle: '77'.repeat(16), harness: 'copilot', label: 'api', state: 'idle' };

function wireOffer(id: string, decision: 'accept' | 'prompt') {
  return { offerId: id.repeat(16), from: peer, expiresInMilliseconds: 60_000, decision };
}

function fakeClient(offers: () => unknown[], register: () => unknown = () => ({})) {
  const request = vi.fn(async (operation: string, _payload: unknown = {}) => {
    switch (operation) {
      case discoveryOperations.register:
        return register();
      case discoveryOperations.offers:
        return { offers: offers() };
      case discoveryOperations.state:
        return {};
      default:
        throw new Error(`unexpected operation: ${operation}`);
    }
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

const runtimes: DiscoveryRuntime[] = [];

function start(
  client: LocalServiceClient,
  overrides: Partial<Parameters<typeof startDiscoveryRuntime>[0]> = {},
) {
  const accept = vi.fn<(offer: DiscoveryOffer) => Promise<void>>().mockResolvedValue(undefined);
  const announce = vi.fn<(offer: DiscoveryOffer) => void>();
  const reportError = vi.fn<(message: string) => void>();
  const runtime = startDiscoveryRuntime({
    client,
    identity,
    accept,
    announce,
    reportError,
    pollMilliseconds: 60_000,
    ...overrides,
  });
  runtimes.push(runtime);
  return { runtime, accept, announce, reportError };
}

const operationsOf = (request: ReturnType<typeof fakeClient>['request']) =>
  request.mock.calls.map(([operation]) => operation);

afterEach(() => {
  for (const runtime of runtimes.splice(0)) {
    runtime.stop();
  }
});

describe('discovery runtime', () => {
  it('accepts covered offers once and announces the rest once', async () => {
    let offers = [wireOffer('aa', 'accept'), wireOffer('bb', 'prompt')];
    const { client } = fakeClient(() => offers);
    const { runtime, accept, announce } = start(client);

    await runtime.tick();
    await runtime.tick();

    expect(accept).toHaveBeenCalledTimes(1);
    expect(accept.mock.calls[0]?.[0].offerId).toBe('aa'.repeat(16));
    expect(announce).toHaveBeenCalledTimes(1);
    expect(announce.mock.calls[0]?.[0].offerId).toBe('bb'.repeat(16));

    offers = [];
    await runtime.tick();
    offers = [wireOffer('bb', 'prompt')];
    await runtime.tick();
    expect(announce).toHaveBeenCalledTimes(2);
  });

  it('reports a failed accept and announces the offer for a manual accept', async () => {
    const { client } = fakeClient(() => [wireOffer('aa', 'accept')]);
    const { runtime, accept, announce, reportError } = start(client);
    accept.mockRejectedValueOnce(new Error('pairing expired'));

    await runtime.tick();
    await vi.waitFor(() => {
      expect(reportError).toHaveBeenCalledWith(
        'Konclave could not accept a local offer: pairing expired',
      );
    });
    expect(announce).toHaveBeenCalledOnce();
  });

  it('does nothing further once stopped during a pass', async () => {
    let release: () => void = () => undefined;
    const { client, request } = fakeClient(
      () => [wireOffer('aa', 'accept')],
      () =>
        new Promise((resolve) => {
          release = () => resolve({});
        }),
    );
    const { runtime, accept } = start(client);
    runtime.markActive();
    const pass = runtime.tick();
    runtime.stop();
    release();
    await pass;
    expect(operationsOf(request)).toEqual([discoveryOperations.register]);
    expect(accept).not.toHaveBeenCalled();
  });

  it('reports idle that arrives while a pass registers again', async () => {
    let release: () => void = () => undefined;
    let held = false;
    const { client, request } = fakeClient(
      () => [],
      () =>
        held
          ? new Promise((resolve) => {
              release = () => resolve({});
            })
          : {},
    );
    const { runtime } = start(client);
    await runtime.tick();
    runtime.markActive();
    held = true;
    const pass = runtime.tick();
    runtime.markIdle();
    release();
    await pass;
    expect(request).toHaveBeenCalledWith(discoveryOperations.state, { state: 'idle' });
  });

  it('reports busy and idle only after registration', async () => {
    const { client, request } = fakeClient(() => []);
    const { runtime } = start(client);

    runtime.markActive();
    expect(operationsOf(request)).not.toContain(discoveryOperations.state);

    await runtime.tick();
    expect(request).toHaveBeenCalledWith(discoveryOperations.state, { state: 'busy' });

    runtime.markActive();
    runtime.markIdle();
    await vi.waitFor(() => {
      expect(request).toHaveBeenLastCalledWith(discoveryOperations.state, { state: 'idle' });
    });
    expect(
      request.mock.calls.filter(([operation]) => operation === discoveryOperations.state),
    ).toHaveLength(2);
  });

  it('stays quiet when discovery is off or the session opted out', async () => {
    const off = fakeClient(
      () => [],
      () => {
        throw new LocalServiceError(discoveryOperations.register, 'not_authorized');
      },
    );
    const disabled = start(off.client);
    await disabled.runtime.tick();
    disabled.runtime.markActive();
    expect(operationsOf(off.request)).toEqual([discoveryOperations.register]);
    expect(disabled.reportError).not.toHaveBeenCalled();

    const optedOut = fakeClient(() => []);
    const hidden = start(optedOut.client, { identity: { label: null } });
    await hidden.runtime.tick();
    hidden.runtime.markActive();
    expect(optedOut.request).not.toHaveBeenCalled();
  });

  it('reports each distinct failure once per outage', async () => {
    let down = true;
    const { client } = fakeClient(
      () => [],
      () => {
        if (down) {
          throw new Error('service closed');
        }
        return {};
      },
    );
    const { runtime, reportError } = start(client);
    await runtime.tick();
    await runtime.tick();
    expect(reportError).toHaveBeenCalledTimes(1);
    expect(reportError).toHaveBeenCalledWith(
      'Konclave discovery registration failed: service closed',
    );
    down = false;
    await runtime.tick();
    down = true;
    await runtime.tick();
    expect(reportError).toHaveBeenCalledTimes(2);
  });

  it('polls on its timer until stopped', async () => {
    vi.useFakeTimers();
    try {
      const { client, request } = fakeClient(() => []);
      const { runtime } = start(client, { pollMilliseconds: 1_000 });
      await vi.advanceTimersByTimeAsync(2_500);
      const calls = request.mock.calls.length;
      expect(calls).toBeGreaterThanOrEqual(4);
      runtime.stop();
      await vi.advanceTimersByTimeAsync(5_000);
      expect(request.mock.calls.length).toBe(calls);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('discovery command helpers', () => {
  it('describes an offer with its accept command', () => {
    const offer: DiscoveryOffer = {
      offerId: 'bb'.repeat(16),
      from: { handle: peer.handle, harness: 'copilot', label: 'api', state: 'idle' },
      expiresInMilliseconds: 1,
      decision: 'prompt',
    };
    expect(describeOffer(offer)).toBe(
      `konclave: api (copilot) offered to connect; accept with /konclave offers accept ${'bb'.repeat(16)}`,
    );
  });

  it('rejects after writing the failure line of a failed command', async () => {
    const lines: string[] = [];
    await expect(
      runDiscoveryCommand(
        { client: fakeClient(() => []).client, output: { write: (line) => void lines.push(line) } },
        'no-such-command',
      ),
    ).rejects.toThrow('unknown subcommand');
    expect(lines).toEqual([expect.stringMatching(/^konclave: unknown subcommand/u)]);
  });

  it('runs a command outside a prompt and writes its output', async () => {
    const lines: string[] = [];
    await runDiscoveryCommand(
      { client: fakeClient(() => []).client, output: { write: (line) => void lines.push(line) } },
      'help',
    );
    expect(lines.join('\n')).toContain('/konclave');
  });
});
