import type { LocalServiceClient } from '../service/client.js';
import { createKonclaveCommands, type CommandDependencies } from '../service/commands.js';

/** Name Claude Code reports for the plugin's `/konclave` skill. */
export const konclaveCommandName = 'konclave:konclave';

/** Metadata Claude Code attaches to a tool call the model made; hook calls carry none. */
export const modelToolUseMetaKey = 'claudecode/toolUseId';

const defaultMaxOutputCharacters = 16_000;
const defaultHandoffMilliseconds = 8_000;
const maxTrackedOutputs = 32;

export interface ClaudeCommandRunnerOptions {
  readonly client: LocalServiceClient;
  readonly handoffMilliseconds?: number;
  readonly maxOutputCharacters?: number;
  readonly commandDependencies?: Omit<CommandDependencies, 'client' | 'output'>;
}

export interface ClaudeCommandRunner {
  /**
   * Answers one `UserPromptExpansion` hook call: the blocking hook output for
   * `/konclave`, or an empty object that lets any other expansion through.
   */
  expansion(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  /**
   * Shows output that work started outside a command produces, such as accepting a
   * local offer, with the next `/konclave` command.
   */
  track(lines: string[], finished: Promise<unknown>): void;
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
  const maxOutputCharacters = options.maxOutputCharacters ?? defaultMaxOutputCharacters;
  // Each run writes to its own buffer, so a handed-off command's later output is never
  // interleaved with another command's output.
  let current: string[] = [];
  const background = new Set<{ readonly lines: string[]; finished: boolean }>();
  const [command] = createKonclaveCommands({
    ...options.commandDependencies,
    client: options.client,
    output: {
      write(line) {
        current.push(line);
      },
    },
    terminalInteractive: () => false,
  });

  const run = async (
    handler: NonNullable<typeof command>['handler'],
    commandArgs: string,
  ): Promise<{ lines: string[]; done: boolean }> => {
    const lines: string[] = [];
    current = lines;
    const finished = handler({
      args: commandArgs,
      command: `/konclave ${commandArgs}`.trim(),
      commandName: 'konclave',
      sessionId: '',
    }).then(() => true);
    let timer: NodeJS.Timeout | undefined;
    const handedOff = new Promise<false>((resolve) => {
      timer = setTimeout(() => resolve(false), handoffMilliseconds);
    });
    const done = await Promise.race([finished, handedOff]);
    clearTimeout(timer);
    if (!done) {
      const handedOffLines = lines.splice(0);
      const pending = { lines, finished: false };
      background.add(pending);
      void finished.then(() => {
        pending.finished = true;
      });
      return { lines: handedOffLines, done };
    }
    return { lines, done };
  };

  return {
    track(lines, finished) {
      const pending = { lines, finished: false };
      background.add(pending);
      for (const earlier of background) {
        if (background.size <= maxTrackedOutputs) {
          break;
        }
        if (earlier.finished) {
          background.delete(earlier);
        }
      }
      const done = () => {
        pending.finished = true;
      };
      void finished.then(done, done);
    },
    async expansion(args) {
      if (
        args.command_source !== 'plugin' ||
        args.command_name !== konclaveCommandName ||
        !command
      ) {
        return {};
      }
      const earlier: string[] = [];
      for (const pending of background) {
        if (pending.finished) {
          background.delete(pending);
        }
        if (pending.lines.length > 0) {
          earlier.push('Output from an earlier /konclave command:', ...pending.lines.splice(0), '');
        }
      }
      const result = await run(
        command.handler,
        typeof args.command_args === 'string' ? args.command_args.trim() : '',
      );
      return blockedExpansion(
        [...earlier, ...result.lines].join('\n'),
        maxOutputCharacters,
        result.done
          ? undefined
          : 'konclave: still running; its remaining output appears with your next /konclave command.',
      );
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

function blockedExpansion(
  text: string,
  maxCharacters: number,
  notice?: string,
): Record<string, unknown> {
  // Keep the newest output when truncating: it holds the current state of the command.
  const body = text.length > maxCharacters ? `…\n${text.slice(text.length - maxCharacters)}` : text;
  const reason = [body, notice].filter((part) => part).join('\n');
  return {
    decision: 'block',
    reason: reason || 'konclave: done',
    hookSpecificOutput: { hookEventName: 'UserPromptExpansion', suppressOriginalPrompt: true },
  };
}
