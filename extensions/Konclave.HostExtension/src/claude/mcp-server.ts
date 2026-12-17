/**
 * Minimal stdio Model Context Protocol server for the Claude Code adapter.
 *
 * Claude Code starts one server process per session and exchanges newline-delimited
 * JSON-RPC 2.0 messages over stdio. Only lifecycle, ping, and tool operations are
 * implemented; anything else receives a method-not-found error. Every inbound value
 * is untrusted until narrowed.
 */

import type { ToolInvocationOutcome } from '../service/tools.js';

export interface McpTool {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  /** Asks Claude Code to load the tool without tool search. */
  readonly alwaysLoad?: boolean;
  /** `meta` is the request's `_meta`, which the client sets and the model cannot. */
  invoke(args: Record<string, unknown>, meta: Record<string, unknown>): Promise<McpToolResult>;
}

export type McpToolResult = ToolInvocationOutcome;

export interface McpServerOptions {
  readonly name: string;
  readonly version: string;
  readonly instructions: string;
  readonly tools: readonly McpTool[];
  /** Declares the Claude Code channel capability so the server may push events. */
  readonly channel?: boolean;
  write(line: string): void;
  /** Observes client notifications such as `notifications/initialized`. */
  onNotification?(method: string): void;
}

export interface McpServer {
  /** Handles one bounded inbound line; resolves after any response has been written. */
  handleLine(line: string): Promise<void>;
  /** Reports a discarded oversized line to the client. */
  rejectOversizedLine(): void;
  /**
   * Pushes one channel event. Claude Code neither acknowledges nor reports dropped
   * events, so a returned call proves only that the line was written.
   *
   * @throws {Error} When the channel capability is not declared or a meta key is not
   * an identifier (Claude Code silently drops such keys).
   */
  notifyChannel(content: string, meta: Readonly<Record<string, string>>): void;
}

const channelMetaKey = /^[A-Za-z0-9_]{1,64}$/u;

export interface LineReader {
  push(chunk: Buffer): void;
}

/**
 * Splits a byte stream into newline-terminated lines without buffering more than
 * {@link maxInboundLineBytes} for any one line. The remainder of an oversized line is
 * discarded through its terminating newline.
 */
export function createLineReader(
  onLine: (line: string) => void,
  onOversized: () => void,
): LineReader {
  let parts: Buffer[] = [];
  let size = 0;
  let discarding = false;
  return {
    push(chunk) {
      let start = 0;
      for (;;) {
        const newline = chunk.indexOf(0x0a, start);
        const piece = chunk.subarray(start, newline === -1 ? chunk.length : newline);
        if (!discarding) {
          if (size + piece.length > maxInboundLineBytes) {
            discarding = true;
            parts = [];
            size = 0;
            onOversized();
          } else {
            parts.push(piece);
            size += piece.length;
          }
        }
        if (newline === -1) {
          return;
        }
        if (!discarding) {
          const line = Buffer.concat(parts).toString('utf8');
          onLine(line.endsWith('\r') ? line.slice(0, -1) : line);
        }
        parts = [];
        size = 0;
        discarding = false;
        start = newline + 1;
      }
    },
  };
}

/** Inbound lines beyond this size are rejected before parsing. */
export const maxInboundLineBytes = 1_048_576;

export const supportedProtocolVersions = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;

const parseError = -32700;
const invalidRequest = -32600;
const methodNotFound = -32601;
const internalError = -32603;
const invalidParams = -32602;

type RequestId = string | number;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isRequestId(value: unknown): value is RequestId {
  return typeof value === 'string' || (typeof value === 'number' && Number.isInteger(value));
}

function negotiateProtocolVersion(params: unknown): string {
  const requested = isRecord(params) ? params.protocolVersion : undefined;
  return (
    supportedProtocolVersions.find((version) => version === requested) ??
    supportedProtocolVersions[0]
  );
}

function successContent(value: unknown): Record<string, unknown> {
  return {
    content: [{ type: 'text', text: JSON.stringify(value ?? null) }],
    ...(isRecord(value) ? { structuredContent: value } : {}),
  };
}

export function createMcpServer(options: McpServerOptions): McpServer {
  const tools = new Map(options.tools.map((tool) => [tool.name, tool]));

  const respond = (id: RequestId | null, result: unknown) => {
    options.write(JSON.stringify({ jsonrpc: '2.0', id, result }));
  };
  const fail = (id: RequestId | null, code: number, message: string) => {
    options.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }));
  };

  const callTool = async (id: RequestId, params: unknown) => {
    if (!isRecord(params) || typeof params.name !== 'string') {
      fail(id, invalidParams, 'tools/call requires a tool name.');
      return;
    }
    const tool = tools.get(params.name);
    if (!tool) {
      fail(id, invalidParams, 'Unknown tool.');
      return;
    }
    const args = params.arguments ?? {};
    if (!isRecord(args)) {
      fail(id, invalidParams, 'Tool arguments must be an object.');
      return;
    }
    const outcome = await tool.invoke(args, isRecord(params._meta) ? params._meta : {});
    switch (outcome.kind) {
      case 'success':
        respond(id, successContent(outcome.value));
        return;
      case 'failure':
        respond(id, { content: [{ type: 'text', text: outcome.message }], isError: true });
        return;
    }
  };

  return {
    notifyChannel(content, meta) {
      if (!options.channel) {
        throw new Error('The channel capability is not declared.');
      }
      if (!Object.keys(meta).every((key) => channelMetaKey.test(key))) {
        throw new Error('Channel meta keys must be identifiers.');
      }
      options.write(
        JSON.stringify({
          jsonrpc: '2.0',
          method: 'notifications/claude/channel',
          params: { content, meta },
        }),
      );
    },
    rejectOversizedLine() {
      fail(null, invalidRequest, 'Message exceeds the inbound size bound.');
    },
    async handleLine(line) {
      if (line.trim().length === 0) {
        return;
      }
      let message: unknown;
      try {
        message = JSON.parse(line);
      } catch {
        fail(null, parseError, 'Message is not valid JSON.');
        return;
      }
      if (!isRecord(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
        // Responses to server-initiated requests are not used; anything else is malformed.
        if (isRecord(message) && message.method === undefined && 'id' in message) {
          return;
        }
        fail(null, invalidRequest, 'Message is not a JSON-RPC 2.0 request.');
        return;
      }
      if (!('id' in message)) {
        options.onNotification?.(message.method);
        return;
      }
      if (!isRequestId(message.id)) {
        fail(null, invalidRequest, 'Request identifier is invalid.');
        return;
      }
      const id = message.id;
      switch (message.method) {
        case 'initialize':
          respond(id, {
            protocolVersion: negotiateProtocolVersion(message.params),
            capabilities: {
              tools: {},
              ...(options.channel ? { experimental: { 'claude/channel': {} } } : {}),
            },
            serverInfo: { name: options.name, version: options.version },
            instructions: options.instructions,
          });
          return;
        case 'ping':
          respond(id, {});
          return;
        case 'tools/list':
          respond(id, {
            tools: options.tools.map((tool) => ({
              name: tool.name,
              description: tool.description,
              inputSchema: tool.inputSchema,
              ...(tool.alwaysLoad ? { _meta: { 'anthropic/alwaysLoad': true } } : {}),
            })),
          });
          return;
        case 'tools/call':
          try {
            await callTool(id, message.params);
          } catch {
            fail(id, internalError, 'The tool call failed inside the Konclave server.');
          }
          return;
        default:
          fail(id, methodNotFound, 'Method not found.');
      }
    },
  };
}
