import { describe, expect, it, vi } from 'vitest';

import { konclaveCommandName, runClaudeCommand } from '../src/claude/commands.js';
import { deriveClaudeCodeProfileId } from '../src/claude/runtime.js';
import type { LocalServiceClient } from '../src/service/client.js';

const environment = { CLAUDE_CODE_SESSION_ID: 'session-one' };

function expansion(args: string, overrides: Record<string, unknown> = {}) {
  return {
    hook_event_name: 'UserPromptExpansion',
    expansion_type: 'slash_command',
    command_name: konclaveCommandName,
    command_args: args,
    command_source: 'plugin',
    prompt: `/konclave ${args}`,
    ...overrides,
  };
}

function serviceClient(request: LocalServiceClient['request']): LocalServiceClient {
  return {
    profile: 'unused',
    connected: true,
    request,
    retire: vi.fn().mockResolvedValue(undefined),
    close: vi.fn(),
  };
}

async function run(hookInput: unknown, connect = vi.fn()) {
  const output = await runClaudeCommand({
    environment,
    moduleDir: '/plugin/server',
    platform: 'linux',
    hookInput,
    connect,
  });
  return { output: output as { decision?: string; reason?: string } | null, connect };
}

describe('Claude Code /konclave command hook', () => {
  it.each([
    [null],
    ['text'],
    [expansion('status', { command_name: 'other:command' })],
    [expansion('status', { command_source: 'project' })],
    [expansion('status', { hook_event_name: 'UserPromptSubmit' })],
  ])('passes through anything but the plugin command: %j', async (hookInput) => {
    const { output, connect } = await run(hookInput);
    expect(output).toBeNull();
    expect(connect).not.toHaveBeenCalled();
  });

  it('answers help without connecting and never starts a model turn', async () => {
    const { output, connect } = await run(expansion('help'));
    expect(connect).not.toHaveBeenCalled();
    expect(output).toMatchObject({
      decision: 'block',
      hookSpecificOutput: { hookEventName: 'UserPromptExpansion', suppressOriginalPrompt: true },
    });
    expect(output?.reason).toContain('Konclave commands');
  });

  it('runs a service command as the session profile and retires the grant', async () => {
    const opened = serviceClient(
      vi.fn().mockResolvedValue({ device_id: 'ab'.repeat(32), profile: 'session' }),
    );
    const connect = vi.fn().mockResolvedValue(opened);
    const { output } = await run(expansion('identity'), connect);
    expect(connect).toHaveBeenCalledWith(
      environment,
      '/plugin/server',
      deriveClaudeCodeProfileId(environment),
      'linux',
    );
    expect(opened.request).toHaveBeenCalled();
    expect(opened.retire).toHaveBeenCalledOnce();
    expect(opened.close).toHaveBeenCalledOnce();
    expect(output?.decision).toBe('block');
  });

  it('reports an unavailable service as command output', async () => {
    const connect = vi.fn().mockRejectedValue(new Error('service down'));
    const { output } = await run(expansion('status'), connect);
    expect(output?.decision).toBe('block');
    expect(output?.reason).toMatch(/^konclave: /u);
  });

  it('reports a missing session identity instead of guessing a profile', async () => {
    const output = (await runClaudeCommand({
      environment: {},
      moduleDir: '/plugin/server',
      platform: 'linux',
      hookInput: expansion('status'),
      connect: vi.fn(),
    })) as { reason?: string };
    expect(output.reason).toContain('CLAUDE_CODE_SESSION_ID');
  });
});
