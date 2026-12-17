# Claude Code plugin

The Claude Code plugin exposes the Konclave agent tools to a Claude Code session.
It is a thin client of the installed shared service, like the
[Copilot extension](../../extensions/Konclave.HostExtension/docs/copilot-cli-extension.md),
and uses the same installer-owned configuration and evidence policy.

## Current scope

The plugin provides:

- the bounded Konclave agent tools, generated from the same router fixture as the
  Copilot tools, over one per-session MCP server; and
- a fail-closed degraded mode when the shared service is unavailable.

It does not yet provide automatic delivery of incoming messages, deterministic
`/konclave` commands, or collaboration-policy hooks. Peer messages are visible only
when the model calls a read tool. Until automatic delivery exists, the plugin starts
no collaboration turns, so no tool-call policy gate is required.

There is no marketplace publication yet. Load a locally built plugin as described
below.

## Load a development build

Build from `extensions/Konclave.HostExtension` with Node.js 24 or later:

```shell
npm ci
npm run build
```

The build assembles `build/claude-plugin/konclave/` containing
`.claude-plugin/plugin.json` and `server/claude-code.mjs`. Load it for one session:

```shell
claude --plugin-dir <repository>/extensions/Konclave.HostExtension/build/claude-plugin/konclave
```

The session requires an initialized installation (see
[installation](../distribution/installation.md)). Claude Code lists the tools as
`mcp__plugin_konclave_konclave__<tool>`.

## Profiles

Claude Code starts one MCP server process per session and sets
`CLAUDE_CODE_SESSION_ID` in its environment. The server derives the profile
`session-` followed by the first 24 hexadecimal characters of
SHA-256(`konclave:claude-code-profile:1\0` || session ID). The domain prefix keeps a
Claude Code profile distinct from a Copilot profile even for an equal identifier
value. The raw session ID is never sent to the service or written to diagnostics.

The profile therefore follows the session identifier Claude Code reports. Whether
resuming, clearing, or forking a session keeps or replaces that identifier is
decided by Claude Code; a changed identifier yields an independent profile.

## Authorization

The grant carries `claude-code` harness metadata and uses the installation's
configured evidence: `AccountTrusted`, or Windows `UserPresence` through the
installed native helper. Harness metadata is not attestation; see
[harness attestation](../development/harness-attestation.md). A connection failure
never falls back to another profile, harness, or weaker evidence.

## Degraded mode

When the session identifier is missing or the service cannot be reached, the server
still completes the MCP handshake but registers no tools. Its instructions tell the
user to run the installed `Install-Konclave.ps1 -Action Status`, repair the native
runtime, and restart Claude Code. A bounded diagnostic is written to stderr.

## Lifecycle

The server retires its session grant when Claude Code closes its standard input or
sends `SIGINT`/`SIGTERM`. If retirement fails, the client closes and finite grant
expiry is the backstop. Each inbound MCP message is limited to 1 MiB; an oversized
message is discarded and answered with an invalid-request error.
