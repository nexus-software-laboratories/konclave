/**
 * Pure mappings between Claude Code hook payloads and the shared collaboration gate.
 *
 * The plugin's hooks are `mcp_tool` hooks: Claude Code calls a tool on this plugin's
 * own MCP server with templated string arguments and interprets a returned JSON
 * object as the hook output.
 */

/** Key of the MCP server in the plugin manifest, also the channel `source`. */
export const claudeServerName = 'konclave';

/** Prefix Claude Code gives this plugin's MCP tools. */
export const claudeToolPrefix = `mcp__plugin_konclave_${claudeServerName}__`;

export const hookToolNames = {
  prompt: 'konclave_hook_prompt',
  preTool: 'konclave_hook_pre_tool',
  stop: 'konclave_hook_stop',
  command: 'konclave_hook_command',
} as const;

const channelOpening = '<channel source="';
const channelHeaderEnd = '">\n';
const channelClosing = '\n</channel>';

/**
 * Returns the content of one channel event, or null when the prompt is not a channel
 * event. Any channel source is unwrapped: authority comes only from the turn token in
 * the content's trusted header, which no other channel can know. The opening tag is
 * assumed to end at the first quote-terminated line, which holds while attribute
 * values contain no line breaks.
 */
export function unwrapChannelPrompt(prompt: string): string | null {
  if (!prompt.startsWith(channelOpening) || !prompt.endsWith(channelClosing)) {
    return null;
  }
  const headerEnd = prompt.indexOf(channelHeaderEnd, channelOpening.length);
  const contentStart = headerEnd + channelHeaderEnd.length;
  const contentEnd = prompt.length - channelClosing.length;
  if (headerEnd < 0 || contentStart > contentEnd || prompt.slice(0, headerEnd).includes('\n')) {
    return null;
  }
  return prompt.slice(contentStart, contentEnd);
}

const konclaveCommandPrompt = /^\/konclave(?::konclave)?(?:\s|$)/u;

/** Returns whether a submitted prompt is a `/konclave` operator command. */
export function isKonclaveCommandPrompt(prompt: string): boolean {
  return konclaveCommandPrompt.test(prompt.trimStart());
}

/** Maps a Claude Code tool name to the name the collaboration gate classifies. */
export function konclaveToolName(claudeToolName: string): string {
  return claudeToolName.startsWith(claudeToolPrefix)
    ? claudeToolName.slice(claudeToolPrefix.length)
    : claudeToolName;
}

export interface PreToolUseInput {
  readonly toolName: string;
  readonly toolArgs: unknown;
  readonly subagent: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Parses templated PreToolUse hook arguments. Claude Code substitutes `tool_input`
 * as a JSON string; an unparsable value becomes undefined so the gate can deny it
 * during an active turn.
 */
export function parsePreToolUseArguments(
  args: Readonly<Record<string, unknown>>,
): PreToolUseInput | null {
  if (typeof args.tool_name !== 'string' || args.tool_name.length === 0) {
    return null;
  }
  let toolArgs: unknown;
  if (typeof args.tool_input === 'string') {
    try {
      toolArgs = JSON.parse(args.tool_input);
    } catch {
      toolArgs = undefined;
    }
  }
  return {
    toolName: konclaveToolName(args.tool_name),
    toolArgs,
    subagent: typeof args.agent_id === 'string' && args.agent_id.length > 0,
  };
}

/** Converts a gate decision to Claude Code PreToolUse hook output. */
export function preToolUseOutput(result: unknown): Record<string, unknown> {
  if (!isRecord(result)) {
    return {};
  }
  if (result.permissionDecision === 'deny') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason:
          typeof result.permissionDecisionReason === 'string'
            ? result.permissionDecisionReason
            : 'Konclave policy denied this action.',
      },
    };
  }
  if (typeof result.additionalContext === 'string') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        additionalContext: result.additionalContext,
      },
    };
  }
  return {};
}
