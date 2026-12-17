import type { LocalServiceClient } from '../service/client.js';
import { createKonclaveCommands, type CommandDependencies } from '../service/commands.js';

/** Name Claude Code reports for the plugin's `/konclave` skill. */
export const konclaveCommandName = 'konclave:konclave';

/** Metadata Claude Code attaches to a tool call the model made; hook calls carry none. */
export const modelToolUseMetaKey = 'claudecode/toolUseId';

const maxReasonCharacters = 16_000;
const defaultHandoffMilliseconds = 8_000;

export interface ClaudeCommandRunnerOptions {
  readonly client: LocalServiceClient;
  readonly handoffMilliseconds?: number;
  readonly commandDependencies?: Omit<CommandDependencies, 'client' | 'output'>;
}

export interface ClaudeCommandRunner {
  /**
   * Answers one `UserPromptExpansion` hook call: the blocking hook output for
   * `/konclave`, or an empty object that lets any other expansion through.
   */
  expansion(args: Record<string, unknown>): Promise<Record<string, unknown>>;
}

/**
 * Runs `/konclave` inside the plugin's MCP server for an `mcp_tool` hook.
 *
 * A command that is still running after the handoff window, such as pairing that waits
 * for the other device, keeps running in the server; the output so far is returned
 * now and the rest is shown with the next `/konclave` command.
 */
export function createClaudeCommandRunner(
  options: ClaudeCommandRunnerOptions,
): ClaudeCommandRunner {
  const handoffMilliseconds = options.handoffMilliseconds ?? defaultHandoffMilliseconds;
  let lines: string[] = [];
  const [command] = createKonclaveCommands({
    ...options.commandDependencies,
    client: options.client,
    output: {
      write(line) {
        lines.push(line);
      },
    },
    terminalInteractive: () => false,
  });

  return {
    async expansion(args) {
      if (
        args.command_source !== 'plugin' ||
        args.command_name !== konclaveCommandName ||
        !command
      ) {
        return {};
      }
      const commandArgs = typeof args.command_args === 'string' ? args.command_args.trim() : '';
      const earlier = lines;
      lines = [];
      const finished = command
        .handler({
          args: commandArgs,
          command: `/konclave ${commandArgs}`.trim(),
          commandName: 'konclave',
          sessionId: '',
        })
        .then(() => true);
      let timer: NodeJS.Timeout | undefined;
      const handedOff = new Promise<false>((resolve) => {
        timer = setTimeout(() => resolve(false), handoffMilliseconds);
      });
      const done = await Promise.race([finished, handedOff]);
      clearTimeout(timer);
      const output = [
        ...(earlier.length > 0
          ? ['Output from an earlier /konclave command:', ...earlier, '']
          : []),
        ...lines,
        ...(done
          ? []
          : [
              'konclave: still running; its remaining output appears with your next /konclave command.',
            ]),
      ];
      lines = [];
      return blockedExpansion(output.join('\n'));
    },
  };
}

/** A client for the degraded server: every service request reports the service unavailable. */
export function unavailableServiceClient(profile: string): LocalServiceClient {
  return {
    profile,
    connected: false,
    request: () =>
      Promise.reject(
        new Error('shared service unavailable; run Install-Konclave.ps1 -Action Status'),
      ),
    retire: () => Promise.resolve(),
    close: () => undefined,
  };
}

function blockedExpansion(text: string): Record<string, unknown> {
  const reason =
    text.length > maxReasonCharacters ? `${text.slice(0, maxReasonCharacters)}\n…` : text;
  return {
    decision: 'block',
    reason: reason || 'konclave: done',
    hookSpecificOutput: { hookEventName: 'UserPromptExpansion', suppressOriginalPrompt: true },
  };
}
