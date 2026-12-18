# Claude Code plugin

The Claude Code plugin exposes the Konclave agent tools to a Claude Code session.
It is a thin client of the installed shared service, like the
[Copilot extension](../../extensions/Konclave.HostExtension/docs/copilot-cli-extension.md),
and uses the same installer-owned configuration and evidence policy.

## Current scope

The plugin provides:

- the bounded Konclave agent tools, generated from the same router fixture as the
  Copilot tools, over one per-session MCP server;
- automatic delivery of policy-authorized collaboration requests through a Claude
  Code channel, under the same contract as Copilot (see
  [delivery](#delivery));
- collaboration-policy enforcement for every tool during an authorized turn;
- deterministic `/konclave` commands (see [commands](#commands)); and
- a fail-closed degraded mode when the shared service is unavailable.

It honors a conversation's opt-in `wake: all` setting, which `/konclave wake`
changes (see
[copilot-delivery-safety](../development/copilot-delivery-safety.md#wake-on-every-message)).
Install it from the repository marketplace (see
[marketplace](#install-from-the-marketplace)), or load a locally built plugin as
described below.

## Install from the marketplace

The repository's `.claude-plugin/marketplace.json` catalog publishes the plugin under
`plugins/konclave-claude/`. Its bytes are materialized from the immutable Release's
`konclave-claude-<version>.zip` after its checksum and provenance are verified, and
marketplace conformance re-checks them on every change, the same flow as the Copilot
marketplace in [ADR 0022](../adr/adr-0022-default-branch-copilot-marketplace.md).

```text
/plugin marketplace add nexus-software-laboratories/konclave
/plugin install konclave@konclave
```

The plugin needs the same installed native runtime as the Copilot plugin.

## Load a development build

Build from `extensions/Konclave.HostExtension` with Node.js 24 or later:

```shell
npm ci
npm run build
```

The build assembles `build/claude-plugin/konclave/` containing
`.claude-plugin/plugin.json`, `server/claude-code.mjs`, and
`skills/konclave/SKILL.md`. Load it for one session:

```shell
claude --plugin-dir <repository>/extensions/Konclave.HostExtension/build/claude-plugin/konclave
```

The session requires an initialized installation (see
[installation](../distribution/installation.md)). Claude Code lists the tools as
`mcp__plugin_konclave_konclave__<tool>`.

## Enable automatic delivery

Channels are a Claude Code research preview, and the plugin is not on Anthropic's
default channel allowlist. Automatic delivery therefore needs the development-channel
flag naming the installed plugin:

```shell
claude --dangerously-load-development-channels plugin:konclave@konclave
```

Claude Code shows a development-channel warning that must be confirmed, then lists
`plugin:konclave@konclave` as a channel for the session. Claude Code ignores the flag
in non-interactive `-p` and Agent SDK sessions, so automatic delivery needs an
interactive session. A delivered event appears as a `← konclave:` line and starts a
model turn; an event that arrives while the session is busy waits for it to become
idle. Without the flag the tools and `/konclave` commands still work; the first
authorized request whose prompt does not start is released, not acknowledged, and
automatic delivery stops for that session (see [delivery](#delivery)).

An organization that adds the plugin to its own channel allowlist can use
`--channels plugin:konclave@konclave` instead. Where an organization has not enabled
channels, or on cloud-provider deployments without channels, the flag does not apply:
the tools and commands work, but nothing is delivered automatically. See Claude
Code's [channels documentation](https://code.claude.com/docs/en/channels).

The identifier for a plugin loaded with `--plugin-dir` rather than installed from a
marketplace is not documented by Claude Code and has not been verified here; to test
automatic delivery, install the plugin from a marketplace.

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

## Delivery

[ADR 0035](../adr/adr-0035-claude-code-collaboration-delivery.md) records the
design. The plugin reuses the Copilot delivery coordinator unchanged:

- Ordinary text, membership, and policy events are history-only. They are
  acknowledged without starting a turn and stay readable through the read tools.
- A directed request to this device, or an answer to its own request, starts a turn
  only when the active collaboration policy authorizes it. The server pushes the
  framed request as one `notifications/claude/channel` event.
- Claiming starts only after the first `UserPromptSubmit` hook call reaches the
  server, which proves the hooks that gate delivered turns are running. If plugin
  hooks are disabled, nothing is ever delivered.
- Claude Code does not acknowledge channel events. A `UserPromptSubmit` hook
  passes the submitted prompt to the server; the turn becomes active only when that
  prompt carries the current turn token in its trusted header. An authorized turn
  whose prompt does not start before its deadline has no acceptance evidence: the
  plugin refuses to complete it, so the coordinator releases the event for later
  delivery instead of acknowledging it, and automatic delivery stops for the rest of
  the session.
- A `Stop` hook marks the session idle, which completes the active turn and lets
  the next event be delivered.
- A `/konclave` command blocks its own expansion, so no model turn and no `Stop`
  follow it. Its prompt is therefore not treated as a turn: outside a running turn
  the command leaves the session idle, and during one the turn's own `Stop` settles
  it.

Hooks are `mcp_tool` hooks that call internal `konclave_hook_*` tools on the
plugin's own server, so they share its grant and turn state without another local
endpoint. A direct model call to a hook tool is denied.

## Policy enforcement

During an authorized turn, a `PreToolUse` hook evaluates every tool call through
`collaboration.action.evaluate`. It fails closed: an unmapped tool, a descendant
agent, a malformed argument, or an unavailable service denies the call. Outside a
turn the hook returns no decision and native permissions apply unchanged. The hook
never grants permission; an allowed call still goes through Claude Code's own
permission checks.

`send_message` is marked `anthropic/alwaysLoad` so a reply-only turn can always
reach it. Its one-use reply authorization is attached inside the server after the
pre-tool hook approved the exact arguments, and a model-supplied
`collaboration_authorization` argument is refused.

## Commands

`/konclave <command> [arguments]` runs the same deterministic commands as the Copilot
extension, with the same help text and argument rules; `/konclave help` lists them.
A command never involves the model:

- `/konclave` is a plugin skill with `disable-model-invocation: true`, so the model
  cannot invoke it.
- A `UserPromptExpansion` `mcp_tool` hook passes the typed arguments verbatim to the
  internal `konclave_hook_command` endpoint of the plugin's own server, which runs the
  command with the session's existing grant. The hook answers with a blocking decision
  whose reason is the command's output, so Claude Code shows it and starts no model
  turn. Any other skill or command passes through unchanged.
- A tool call the model makes carries Claude Code's tool-use metadata, which a hook
  call does not; the server refuses `konclave_hook_command` whenever that metadata is
  present. Operator commands such as `/konclave wake` therefore stay out of the agent
  tool surface even when plugin hooks are disabled.
- A command still running after a few seconds, such as pairing that waits for the
  other device, keeps running in the server. The output so far is shown now; the rest
  is shown, labeled, with the next `/konclave` command, and is lost if the session
  ends first.

With hooks disabled, `/konclave` does not run and the skill's body tells the model to
take no action. Claude Code prefixes the output with a fixed line saying a hook
blocked the operation; that is its display format, not a failure. Claude Code keeps
the output in the session's local transcript file but not in the model's context.

Like any process of the same operating-system account, a command the model runs
through the Bash tool can reach the shared service under `AccountTrusted`; Bash is
governed by Claude Code's own permissions, not by Konclave.

## Connect to another session on this computer

When local discovery is enabled for an `AccountTrusted` installation, each Claude Code
and Copilot session registers with the shared service under its project directory's
name ([ADR 0036](../adr/adr-0036-same-installation-session-discovery.md)):

- `/konclave sessions` lists the other discoverable sessions with their harness and
  busy or idle state. Working directories and identifiers are never listed.
- `/konclave connect <session-label>` offers a connection to one listed session. If
  the two sessions already share a conversation, it selects that conversation instead
  of pairing again.
- `/konclave offers` shows offers addressed to this session;
  `/konclave offers accept <offer>` or `decline <offer>` answers one. Accepting
  completes the pairing under this session's own grant.
- `/konclave discover as <label>` renames this session in the roster;
  `/konclave discover off` removes it.

While it runs, each session checks for offers every few seconds. An offer that
`local-auto-accept` covers is accepted automatically under this session's own grant;
any other offer is announced once and waits for `/konclave offers accept`. Claude
Code shows both outcomes with the next `/konclave` command, Copilot in the session
timeline. An automatic accept never replaces an active conversation; it names the new
conversation for `/konclave use`. A failed automatic accept is announced like any
other offer. Each session reports itself busy from a prompt until its turn ends, and
idle otherwise; a `/konclave` command alone does not make it busy. Accepting grants conversation membership only, never permission to
work.

On completion each side records the peer's label as a trusted-device alias, unless
the peer already has one or the alias names another device. These are operator
commands only; no agent tool can connect or accept.

## Degraded mode

When the session identifier is missing or the service cannot be reached, the server
still completes the MCP handshake but registers only the inert hook endpoints,
which return no decision so the fail-closed hook cannot block unrelated tools. Its instructions tell the
user to run the installed `Install-Konclave.ps1 -Action Status`, repair the native
runtime, and restart Claude Code. A bounded diagnostic is written to stderr.

## Lifecycle

The server retires its session grant when Claude Code closes its standard input or
sends `SIGINT`/`SIGTERM`. If retirement fails, the client closes and finite grant
expiry is the backstop. Each inbound MCP message is limited to 1 MiB; an oversized
message is discarded and answered with an invalid-request error.
