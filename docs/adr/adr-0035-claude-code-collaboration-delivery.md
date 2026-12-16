---
title: Deliver collaboration turns to Claude Code through a plugin channel
status: Proposed
date: 2026-12-16
authors:
  - Konclave maintainers
tags:
  - adapters
  - delivery
  - authorization
  - harnesses
supersedes: []
superseded_by: []
---

# Deliver collaboration turns to Claude Code through a plugin channel

## Context and scope

Konclave's Copilot extension starts a model turn for a directed request to this device,
or for an answer to this device's own outgoing request, under an active collaboration
policy. Everything else (ordinary text, membership changes, policy exchanges) stays
in history. The local service authorizes each turn through `collaboration.turn.*` and
`collaboration.action.evaluate`, and currently allows those operations only for
`Copilot` grants.

Claude Code sessions already reach the agent tools through a per-session plugin MCP
server. This decision covers how the same collaboration turns reach a Claude Code
session, with the same delivery safety contract. It also records a local opt-in
that lets an operator wake a session for every incoming message.

It does not change the protocol, relay, enrollment, collaboration-policy format, or
the Copilot adapter's behavior.

## Verified facts and assumptions

Verified with Claude Code 2.1.347–2.1.348 in a throwaway probe:

- A plugin MCP server that declares the `claude/channel` capability can push
  `notifications/claude/channel`. An idle session started a turn about 40 ms after
  the notification. Events that arrive during a turn are delivered together in the
  next turn, which starts automatically.
- Claude Code does not acknowledge channel notifications. A server cannot tell
  whether channels are enabled; without enablement, events are dropped silently.
- The `UserPromptSubmit` hook fired once per channel event, 200–390 ms after it
  was emitted, and its `prompt` field contained the event's attributes. The
  documentation does not list channel delivery as a trigger, so this behavior is
  observed, not contractual.
- The model treated channel content as untrusted. It refused to call a tool when
  the request came from the event, and complied when the instruction came from a
  trusted system prompt.
- The MCP server process receives `CLAUDE_CODE_SESSION_ID` for its own session.
- Every session grant carries the `DELIVERY` capability, so delivery claim,
  acknowledgement, release, and heartbeat already work for `claude-code` grants.

From Claude Code documentation:

- `_meta: { "anthropic/alwaysLoad": true }` on an MCP tool loads it without tool
  search.
- A hook of type `mcp_tool` calls a tool on a named MCP server; a plugin's own
  server is addressed as `plugin:<plugin>:<server>`. `PreToolUse` hooks can deny a
  call with `permissionDecision: "deny"`.
- Channels are a research preview. A custom channel needs `--channels` with an
  allowlisted plugin, or `--dangerously-load-development-channels` during
  development, and organization policy can disable channels.

Assumptions:

- A `mcp_tool` hook's PreToolUse decision is honored like a command hook's. This is
  not explicitly documented and is confirmed by the adapter's acceptance test
  before release.
- Tools a hook calls are also listed to the model. They are therefore designed to
  grant nothing when the model calls them directly.

## Decision drivers

- One delivery safety contract on every paved harness.
- Acknowledge delivery only on evidence that the harness accepted the event.
- No new local endpoint or trust boundary.
- Fail closed when the harness cannot provide a required guarantee.
- Keep the default no wider than today; make any widening an explicit local choice.

## Decision

### Same contract, second paved harness

The local service treats `Copilot` and `ClaudeCode` as harnesses with a paved
collaboration adapter. Both may call `collaboration.turn.authorize`,
`collaboration.turn.complete`, and `collaboration.action.evaluate` while they own
the delivery lease. Harness metadata stays non-attesting. The check records which
adapters implement the gate, not who the caller is. Existing denial reason strings
remain unchanged as wire values.

The Claude Code adapter reuses the shared delivery coordinator, wake budget,
framing, and policy gate. Ordinary text, membership changes, and policy exchanges
remain history-only by default.

### Wake through the plugin channel

The plugin's MCP server declares `claude/channel` and sends one framed delivery per
turn as channel content. Channel `meta` carries the notification identifier and the
turn kind. Peer text stays inside the adapter-authored untrusted boundary, as in
Copilot framing.

### Acknowledge on observed acceptance

A plugin `UserPromptSubmit` hook of type `mcp_tool` passes the submitted prompt to
the server. When it contains an outstanding notification identifier, the server
records acceptance and acknowledges that event. If no evidence arrives within the
prompt-start deadline, the server releases the claim for redelivery and stops
claiming new work for the rest of the process. Status then reports that channels
appear unavailable for this session. Redelivered events are recognized by
notification identifier, so a repeated event never starts a second turn.

### Enforce the turn inside the server and in a pre-tool hook

Konclave tools run inside the server, which enforces the active turn directly. It
stages the one-use reply authorization and injects it only after exact argument
matching. The token never appears in model-visible arguments.

`send_message` is marked `anthropic/alwaysLoad`, so a reply-only turn never depends
on tool search. The adapter does not start a reply-only turn unless the server
advertised `send_message` as always loaded in the session's tool list.

A plugin `PreToolUse` hook of type `mcp_tool` matches every tool and asks the server
for a decision. During an active turn, the server applies the same live policy and
claim check as Copilot and returns allow or deny. A missing, failing, or timed-out
hook denies during an active turn (`onFailure: "block"`). Outside a turn, the server
returns no decision, so the session's normal permissions apply.

The hook-facing tools are evaluation queries. Calling them directly from the model
neither starts nor completes a turn, nor issues authorization.

### Opt-in wake for every message

A local per-conversation setting, `wake`, takes `requests` (default) or `all`. Only
a deterministic operator command can change it, never a model tool or peer content.
It applies to every paved harness.

With `all`, an ordinary text message that would be history-only starts a
notification turn instead. A notification turn:

- carries no reply reservation and no work authority;
- frames the message as untrusted information for the operator;
- counts against the same wake budget; and
- is acknowledged on acceptance evidence like any other turn.

Directed requests and continuations keep their existing authorization.

### Channels unavailable

Without channel enablement the plugin still provides every tool. Automatic delivery
reports itself unavailable after the first missing acceptance and claims no more
work. There is no polling fallback that would start turns.

## Serious alternatives

### Cross-session messaging inbox

Claude Code's per-session inbox socket wakes idle sessions today. Its message format
is not a documented integration surface, and it would present Konclave deliveries
as messages from another Claude session.

### Plugin monitor

Monitor output reaches the model as notifications, but there is no documented
guarantee that it wakes an idle session, and monitors do not run in print mode.

### Model-reported acknowledgement

The model acknowledged reliably only under a trusted instruction, and an
acknowledgement that depends on model compliance is weaker evidence than the
harness's own prompt submission.

### Private hook-to-server endpoint

A command hook could connect to a server-owned named pipe or socket. That adds a
local endpoint with its own access control, while `mcp_tool` hooks reuse the
connection Claude Code already owns.

## Consequences

- Claude Code sessions receive collaboration turns with the same safety contract as
  Copilot sessions.
- Automatic delivery requires channel enablement, a research-preview Claude Code
  feature. Without it, Claude Code sessions are tool-only.
- Acceptance evidence relies on observed, undocumented `UserPromptSubmit` behavior
  for channel prompts. A Claude Code change would make delivery report itself
  unavailable rather than lose or duplicate work.
- `wake: all` lets conversation members start notification turns. It stays off
  unless the operator enables it for a conversation.
- The service change is limited to which harnesses may call the collaboration
  operations. Turn tokens, policy evaluation, and lease checks are unchanged.

## Confirmation

- Table tests cover the paved-harness decision for every harness kind and the
  delivery-lease denial reasons.
- Collaboration authorization tests run for both `Copilot` and `ClaudeCode` grants.
- Adapter tests cover acceptance evidence, release on missing evidence, duplicate
  suppression, token injection, and fail-closed pre-tool decisions.
- An acceptance test in a real Claude Code session confirms channel wake,
  `UserPromptSubmit` evidence, and `mcp_tool` PreToolUse denial before release.
