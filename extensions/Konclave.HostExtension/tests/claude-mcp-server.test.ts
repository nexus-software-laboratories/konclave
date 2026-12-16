import { describe, expect, it } from 'vitest';

import {
  createLineReader,
  createMcpServer,
  maxInboundLineBytes,
  type McpTool,
} from '../src/claude/mcp-server.js';

function harness(tools: McpTool[] = []) {
  const written: unknown[] = [];
  const server = createMcpServer({
    name: 'konclave',
    version: '1.2.3',
    instructions: 'instructions text',
    tools,
    write: (line) => written.push(JSON.parse(line)),
  });
  return { server, written };
}

const echoTool: McpTool = {
  name: 'echo',
  description: 'Echoes arguments.',
  inputSchema: { type: 'object' },
  invoke: async (args) => ({ kind: 'success', value: { echoed: args } }),
};

describe('createMcpServer', () => {
  it('negotiates a supported protocol version and advertises tools', async () => {
    const { server, written } = harness();
    await server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26' },
      }),
    );
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 1,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'konclave', version: '1.2.3' },
          instructions: 'instructions text',
        },
      },
    ]);
  });

  it('answers an unsupported protocol version with its preferred version', async () => {
    const { server, written } = harness();
    await server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 'a',
        method: 'initialize',
        params: { protocolVersion: '1999' },
      }),
    );
    expect(written).toMatchObject([{ id: 'a', result: { protocolVersion: '2025-06-18' } }]);
  });

  it('lists tools with their input schemas', async () => {
    const { server, written } = harness([echoTool]);
    await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 2,
        result: {
          tools: [
            { name: 'echo', description: 'Echoes arguments.', inputSchema: { type: 'object' } },
          ],
        },
      },
    ]);
  });

  it('returns structured content for an object result', async () => {
    const { server, written } = harness([echoTool]);
    await server.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'echo', arguments: { value: 1 } },
      }),
    );
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 3,
        result: {
          content: [{ type: 'text', text: '{"echoed":{"value":1}}' }],
          structuredContent: { echoed: { value: 1 } },
        },
      },
    ]);
  });

  it('returns text content only for a non-object result and defaults missing arguments', async () => {
    const seen: unknown[] = [];
    const listTool: McpTool = {
      ...echoTool,
      invoke: async (args) => {
        seen.push(args);
        return { kind: 'success', value: [1, 2] };
      },
    };
    const { server, written } = harness([listTool]);
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'echo' } }),
    );
    expect(seen).toEqual([{}]);
    expect(written).toEqual([
      { jsonrpc: '2.0', id: 4, result: { content: [{ type: 'text', text: '[1,2]' }] } },
    ]);
  });

  it('reports a tool failure as an error result rather than a protocol error', async () => {
    const failing: McpTool = {
      ...echoTool,
      invoke: async () => ({ kind: 'failure', message: 'refused' }),
    };
    const { server, written } = harness([failing]);
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'echo' } }),
    );
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 5,
        result: { content: [{ type: 'text', text: 'refused' }], isError: true },
      },
    ]);
  });

  it.each([
    [{ arguments: {} }, 'tools/call requires a tool name.'],
    [{ name: 'missing' }, 'Unknown tool.'],
    [{ name: 'echo', arguments: [1] }, 'Tool arguments must be an object.'],
  ])('rejects invalid tool call parameters %j', async (params, message) => {
    const { server, written } = harness([echoTool]);
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/call', params }),
    );
    expect(written).toEqual([{ jsonrpc: '2.0', id: 6, error: { code: -32602, message } }]);
  });

  it('answers an unexpected tool exception with an internal error', async () => {
    const { server, written } = harness([
      { ...echoTool, invoke: async () => Promise.reject(new Error('secret detail')) },
    ]);
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'echo' } }),
    );
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: 9,
        error: { code: -32603, message: 'The tool call failed inside the Konclave server.' },
      },
    ]);
  });

  it('answers ping and rejects unknown methods', async () => {
    const { server, written } = harness();
    await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'ping' }));
    await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'resources/list' }));
    expect(written).toEqual([
      { jsonrpc: '2.0', id: 7, result: {} },
      { jsonrpc: '2.0', id: 8, error: { code: -32601, message: 'Method not found.' } },
    ]);
  });

  it('ignores notifications, client responses, and blank lines', async () => {
    const { server, written } = harness();
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    );
    await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 9, result: {} }));
    await server.handleLine('   ');
    expect(written).toEqual([]);
  });

  it.each([
    ['not json', -32700, 'Message is not valid JSON.'],
    ['[]', -32600, 'Message is not a JSON-RPC 2.0 request.'],
    ['{"jsonrpc":"1.0","id":1,"method":"ping"}', -32600, 'Message is not a JSON-RPC 2.0 request.'],
    ['{"jsonrpc":"2.0","id":1.5,"method":"ping"}', -32600, 'Request identifier is invalid.'],
    ['{"jsonrpc":"2.0","id":null,"method":"ping"}', -32600, 'Request identifier is invalid.'],
  ])('rejects malformed input %s', async (line, code, message) => {
    const { server, written } = harness();
    await server.handleLine(line);
    expect(written).toEqual([{ jsonrpc: '2.0', id: null, error: { code, message } }]);
  });

  it('reports an oversized line without an identifier', () => {
    const { server, written } = harness();
    server.rejectOversizedLine();
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Message exceeds the inbound size bound.' },
      },
    ]);
  });
});

describe('channel events', () => {
  function channelServer(channel: boolean) {
    const written: unknown[] = [];
    const notifications: string[] = [];
    const server = createMcpServer({
      name: 'konclave',
      version: '1.2.3',
      instructions: 'instructions text',
      tools: [],
      channel,
      write: (line) => written.push(JSON.parse(line)),
      onNotification: (method) => notifications.push(method),
    });
    return { server, written, notifications };
  }

  it('writes a channel notification with identifier meta keys', () => {
    const { server, written } = channelServer(true);
    server.notifyChannel('body', { kind: 'k_1' });
    expect(written).toEqual([
      {
        jsonrpc: '2.0',
        method: 'notifications/claude/channel',
        params: { content: 'body', meta: { kind: 'k_1' } },
      },
    ]);
  });

  it('refuses meta keys that Claude Code would drop', () => {
    const { server, written } = channelServer(true);
    expect(() => server.notifyChannel('body', { 'event-id': 'x' })).toThrow('identifiers');
    expect(written).toEqual([]);
  });

  it('refuses channel events without the capability', () => {
    const { server } = channelServer(false);
    expect(() => server.notifyChannel('body', {})).toThrow('capability');
  });

  it('reports client notifications', async () => {
    const { server, notifications } = channelServer(true);
    await server.handleLine(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    );
    expect(notifications).toEqual(['notifications/initialized']);
  });
});

describe('createLineReader', () => {
  function collect() {
    const lines: string[] = [];
    let oversized = 0;
    const reader = createLineReader(
      (line) => lines.push(line),
      () => {
        oversized += 1;
      },
    );
    return { reader, lines, oversized: () => oversized };
  }

  it('splits lines across chunk boundaries and strips carriage returns', () => {
    const { reader, lines } = collect();
    reader.push(Buffer.from('{"a":1}\r\n{"b"'));
    reader.push(Buffer.from(':2}\n\n'));
    expect(lines).toEqual(['{"a":1}', '{"b":2}', '']);
  });

  it('holds an unterminated line until its newline arrives', () => {
    const { reader, lines } = collect();
    reader.push(Buffer.from('partial'));
    expect(lines).toEqual([]);
    reader.push(Buffer.from('\n'));
    expect(lines).toEqual(['partial']);
  });

  it('discards an oversized line through its newline and resumes afterwards', () => {
    const { reader, lines, oversized } = collect();
    reader.push(Buffer.alloc(maxInboundLineBytes, 0x61));
    expect(oversized()).toBe(0);
    reader.push(Buffer.from('bb'));
    expect(oversized()).toBe(1);
    reader.push(Buffer.alloc(1024, 0x63));
    reader.push(Buffer.from('dd\nnext\n'));
    expect(oversized()).toBe(1);
    expect(lines).toEqual(['next']);
  });

  it('accepts a line exactly at the bound', () => {
    const { reader, lines, oversized } = collect();
    reader.push(Buffer.alloc(maxInboundLineBytes, 0x61));
    reader.push(Buffer.from('\n'));
    expect(oversized()).toBe(0);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toHaveLength(maxInboundLineBytes);
  });
});
