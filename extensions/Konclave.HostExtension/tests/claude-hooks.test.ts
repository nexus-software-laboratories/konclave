import { describe, expect, it } from 'vitest';

import {
  isKonclaveCommandPrompt,
  konclaveToolName,
  parsePreToolUseArguments,
  preToolUseOutput,
  unwrapChannelPrompt,
} from '../src/claude/hooks.js';

describe('unwrapChannelPrompt', () => {
  it('returns the content of a konclave channel event', () => {
    expect(
      unwrapChannelPrompt(
        '<channel source="konclave" kind="konclave_delivery">\nbody\nline\n</channel>',
      ),
    ).toBe('body\nline');
  });

  it('unwraps any channel source, leaving authority to the trusted header', () => {
    expect(unwrapChannelPrompt('<channel source="other" kind="x">\nbody\n</channel>')).toBe('body');
  });

  it('accepts the plugin-scoped server name', () => {
    expect(
      unwrapChannelPrompt('<channel source="plugin:konclave:konclave" a="b">\nbody\n</channel>'),
    ).toBe('body');
  });

  it.each([
    'plain prompt',
    '<channel source="konclave" kind="x">body</channel>',
    '<channel source="konclave">\nbody',
  ])('rejects %s', (prompt) => {
    expect(unwrapChannelPrompt(prompt)).toBeNull();
  });
});

describe('konclaveToolName', () => {
  it('strips only this plugin server prefix', () => {
    expect(konclaveToolName('mcp__plugin_konclave_konclave__send_message')).toBe('send_message');
    expect(konclaveToolName('mcp__other__send_message')).toBe('mcp__other__send_message');
    expect(konclaveToolName('Bash')).toBe('Bash');
  });
});

describe('parsePreToolUseArguments', () => {
  it('parses templated hook arguments', () => {
    expect(
      parsePreToolUseArguments({
        tool_name: 'mcp__plugin_konclave_konclave__send_message',
        tool_input: '{"text":"hi"}',
        agent_id: '',
      }),
    ).toEqual({ toolName: 'send_message', toolArgs: { text: 'hi' }, subagent: false });
  });

  it('marks subagent calls and leaves unparsable input undefined', () => {
    expect(
      parsePreToolUseArguments({ tool_name: 'Bash', tool_input: '{', agent_id: 'agent-1' }),
    ).toEqual({ toolName: 'Bash', toolArgs: undefined, subagent: true });
  });

  it('rejects a missing tool name', () => {
    expect(parsePreToolUseArguments({ tool_input: '{}' })).toBeNull();
  });
});

describe('preToolUseOutput', () => {
  it('maps a denial', () => {
    expect(
      preToolUseOutput({ permissionDecision: 'deny', permissionDecisionReason: 'no' }),
    ).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: 'no',
      },
    });
  });

  it('maps added context without granting permission', () => {
    expect(preToolUseOutput({ additionalContext: 'ok', modifiedArgs: { a: 1 } })).toEqual({
      hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: 'ok' },
    });
  });

  it('returns no decision otherwise', () => {
    expect(preToolUseOutput(undefined)).toEqual({});
  });
});

describe('isKonclaveCommandPrompt', () => {
  it.each([
    '/konclave',
    '/konclave status',
    '  /konclave:konclave send -- hi',
    '/konclave:konclave',
  ])('recognizes %j', (prompt) => {
    expect(isKonclaveCommandPrompt(prompt)).toBe(true);
  });

  it.each([
    '/konclaves',
    '/konclave:other',
    'run /konclave status',
    '/konclave-status',
    '',
    '<channel source="plugin:konclave:konclave">\n/konclave status\n</channel>',
  ])('rejects %j', (prompt) => {
    expect(isKonclaveCommandPrompt(prompt)).toBe(false);
  });
});
