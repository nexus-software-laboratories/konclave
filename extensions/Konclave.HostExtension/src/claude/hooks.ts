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
} as const;

// A channel bound from a plugin may be named by its server key or its plugin-scoped name.
const channelOpenings = [
  `<channel source="${claudeServerName}"`,
  `<channel source="plugin:konclave:${claudeServerName}"`,
];
const channelHeaderEnd = '>\n';
const channelClosing = '\n</channel>';

/**
 * Returns the content of one channel event from this server, or null when the prompt
 * is anything else. Attribute values come only from this server's identifier-only
 * meta keys, so the first header terminator ends the opening tag.
 */
export function unwrapChannelPrompt(prompt: string): string | null {
  const opening = channelOpenings.find((candidate) => prompt.startsWith(candidate));
  if (opening === undefined || !prompt.endsWith(channelClosing)) {
    return null;
  }
  const headerEnd = prompt.indexOf(channelHeaderEnd, opening.length);
  if (
    headerEnd < 0 ||
    headerEnd + channelHeaderEnd.length > prompt.length - channelClosing.length
  ) {
    return null;
  }
  return prompt.slice(headerEnd + channelHeaderEnd.length, prompt.length - channelClosing.length);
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
