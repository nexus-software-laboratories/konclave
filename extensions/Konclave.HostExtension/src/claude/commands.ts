import type { LocalServiceClient } from '../service/client.js';
import { createKonclaveCommands, type CommandDependencies } from '../service/commands.js';
import { deriveClaudeCodeProfileId } from './runtime.js';

/** Name Claude Code reports for the plugin's `/konclave` command. */
export const konclaveCommandName = 'konclave:konclave';

const maxReasonCharacters = 16_000;

export interface ClaudeCommandInput {
  readonly environment: Readonly<Record<string, string | undefined>>;
  readonly moduleDir: string;
  readonly platform: NodeJS.Platform;
  readonly hookInput: unknown;
  readonly connect: (
    environment: Readonly<Record<string, string | undefined>>,
    moduleDir: string,
    profile: string,
    platform: NodeJS.Platform,
  ) => Promise<LocalServiceClient>;
  readonly commandDependencies?: Omit<CommandDependencies, 'client' | 'output'>;
}

/**
 * Runs `/konclave` for a `UserPromptExpansion` hook and returns the hook output.
 *
 * The command runs in this hook process rather than as a tool of the plugin's MCP
 * server, so a model can never reach operator commands even when hooks are disabled.
 * The output blocks the expansion: Claude Code shows the command's result to the user
 * and never starts a model turn. Any other expansion returns `null` and passes through.
 */
export async function runClaudeCommand(input: ClaudeCommandInput): Promise<object | null> {
  const args = konclaveCommandArguments(input.hookInput);
  if (args === null) {
    return null;
  }
  const lines: string[] = [];
  let connected: Promise<LocalServiceClient> | undefined;
  try {
    const profile = deriveClaudeCodeProfileId(input.environment);
    // Connect on the first service request so `help` and argument errors answer even
    // when the shared service is down.
    const connect = () =>
      (connected ??= input.connect(input.environment, input.moduleDir, profile, input.platform));
    const client: LocalServiceClient = {
      profile,
      get connected() {
        return connected !== undefined;
      },
      request: async (operation, payload, options) =>
        (await connect()).request(operation, payload, options),
      retire: async () => {
        await (await connected)?.retire();
      },
      close: () => {
        void connected?.then((opened) => opened.close()).catch(() => undefined);
      },
    };
    const [command] = createKonclaveCommands({
      ...input.commandDependencies,
      client,
      output: {
        write(line) {
          lines.push(line);
        },
      },
      terminalInteractive: () => false,
    });
    await command?.handler({
      args,
      command: `/konclave ${args}`.trim(),
      commandName: 'konclave',
      sessionId: input.environment.CLAUDE_CODE_SESSION_ID ?? '',
    });
  } catch (error) {
    lines.push(`konclave: ${error instanceof Error ? error.message : 'command failed'}`);
  } finally {
    const opened = await connected?.catch(() => undefined);
    if (opened) {
      await opened.retire().catch(() => undefined);
      opened.close();
    }
  }
  return blockedExpansion(lines.join('\n'));
}

function konclaveCommandArguments(hookInput: unknown): string | null {
  if (typeof hookInput !== 'object' || hookInput === null) {
    return null;
  }
  const record = hookInput as Record<string, unknown>;
  if (
    record.hook_event_name !== 'UserPromptExpansion' ||
    record.command_source !== 'plugin' ||
    record.command_name !== konclaveCommandName
  ) {
    return null;
  }
  return typeof record.command_args === 'string' ? record.command_args.trim() : '';
}

function blockedExpansion(text: string): object {
  const reason =
    text.length > maxReasonCharacters ? `${text.slice(0, maxReasonCharacters)}\n…` : text;
  return {
    decision: 'block',
    reason: reason || 'konclave: done',
    hookSpecificOutput: { hookEventName: 'UserPromptExpansion', suppressOriginalPrompt: true },
  };
}
