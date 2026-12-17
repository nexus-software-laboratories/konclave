import { describe, expect, it, vi } from 'vitest';

import {
  createClaudeCommandRunner,
  konclaveCommandName,
  unavailableServiceClient,
} from '../src/claude/commands.js';
import type { LocalServiceClient } from '../src/service/client.js';

function expansion(args: string, overrides: Record<string, unknown> = {}) {
  return {
    command_name: konclaveCommandName,
    command_args: args,
    command_source: 'plugin',
    ...overrides,
  };
}

function serviceClient(request: LocalServiceClient['request']): LocalServiceClient {
  return {
    profile: 'session-test',
    connected: true,
    request,
    retire: vi.fn().mockResolvedValue(undefined),
    close: vi.fn(),
  };
}

describe('Claude Code /konclave command runner', () => {
  it.each([
    [expansion('status', { command_name: 'other:command' })],
    [expansion('status', { command_source: 'project' })],
    [{}],
  ])('lets any other expansion through: %j', async (args) => {
    const request = vi.fn();
    const runner = createClaudeCommandRunner({ client: serviceClient(request) });
    await expect(runner.expansion(args)).resolves.toEqual({});
    expect(request).not.toHaveBeenCalled();
  });

  it('blocks the expansion with the command output so no model turn starts', async () => {
    const runner = createClaudeCommandRunner({ client: serviceClient(vi.fn()) });
    const output = await runner.expansion(expansion('help'));
    expect(output).toMatchObject({
      decision: 'block',
      hookSpecificOutput: { hookEventName: 'UserPromptExpansion', suppressOriginalPrompt: true },
    });
    expect(output.reason).toContain('Konclave commands');
  });

  it('shows tracked background output once and keeps only recent finished entries', async () => {
    const runner = createClaudeCommandRunner({ client: serviceClient(vi.fn()) });
    let release: () => void = () => undefined;
    runner.track(
      ['still running'],
      new Promise<void>((resolve) => {
        release = resolve;
      }),
    );
    for (let index = 0; index < 40; index += 1) {
      runner.track([`notice ${index}`], Promise.resolve());
    }
    await Promise.resolve();
    runner.track(['newest'], Promise.resolve());
    const first = String((await runner.expansion(expansion('help'))).reason);
    expect(first).toContain('still running');
    expect(first).toContain('newest');
    expect(first).not.toContain('notice 0\n');
    expect(first).toContain('notice 39');
    release();
    const second = String((await runner.expansion(expansion('help'))).reason);
    expect(second).not.toContain('Output from an earlier /konclave command');
  });

  it('runs service commands through the session client', async () => {
    const request = vi.fn().mockResolvedValue({ device_id: 'ab'.repeat(32) });
    const runner = createClaudeCommandRunner({ client: serviceClient(request) });
    const output = await runner.expansion(expansion('identity'));
    expect(request).toHaveBeenCalled();
    expect(output.decision).toBe('block');
  });

  it('hands off a long command and shows its remaining output next time', async () => {
    let release: () => void = () => undefined;
    const request = vi.fn(
      () =>
        new Promise((resolve) => {
          release = () => resolve({ device_id: 'cd'.repeat(32) });
        }),
    );
    const runner = createClaudeCommandRunner({
      client: serviceClient(request),
      handoffMilliseconds: 10,
    });
    const first = await runner.expansion(expansion('identity'));
    expect(String(first.reason).endsWith('appears with your next /konclave command.')).toBe(true);
    release();
    await new Promise((resolve) => setTimeout(resolve, 0));
    const second = await runner.expansion(expansion('help'));
    expect(second.reason).toContain('Output from an earlier /konclave command:');
    expect(second.reason).toContain('cd'.repeat(32));
  });

  it('treats missing arguments as an empty command', async () => {
    const runner = createClaudeCommandRunner({ client: serviceClient(vi.fn()) });
    const output = await runner.expansion({
      command_name: konclaveCommandName,
      command_source: 'plugin',
      command_args: 7,
    });
    expect(output.decision).toBe('block');
  });

  it('keeps the newest output when a command prints more than the display limit', async () => {
    const ids = Array.from({ length: 400 }, (_, index) => index.toString(16).padStart(64, '0'));
    const request = vi.fn().mockResolvedValue({ conversation_ids: ids });
    const runner = createClaudeCommandRunner({
      client: serviceClient(request),
      maxOutputCharacters: 200,
    });
    await runner.expansion(expansion('output verbose'));
    const output = await runner.expansion(expansion('conversations'));
    expect(String(output.reason).startsWith('…\n')).toBe(true);
    expect(String(output.reason).length).toBeLessThanOrEqual(202);
  });

  it('gives the degraded client a harmless lifecycle', async () => {
    const client = unavailableServiceClient('unavailable');
    expect(client.connected).toBe(false);
    await expect(client.retire()).resolves.toBeUndefined();
    expect(client.close()).toBeUndefined();
  });

  it('reports an unavailable service as command output', async () => {
    const runner = createClaudeCommandRunner({ client: unavailableServiceClient('unavailable') });
    const output = await runner.expansion(expansion('status'));
    expect(output.reason).toMatch(/^konclave: .*unavailable/u);
    const help = await runner.expansion(expansion('help'));
    expect(help.reason).toContain('Konclave commands');
  });
});
