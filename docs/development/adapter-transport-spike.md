# Harness-neutral adapter transport spike

> **Historical spike.** ADR 0008 supersedes the selected per-session process model.
> These results explain why extension-owned tools are feasible and why a
> harness-neutral local boundary matters; they are not the current Copilot runtime.

Issue [#26](https://github.com/nexus-software-laboratories/konclave/issues/26)
requires executable evidence before Konclave freezes a local adapter contract. This
spike compares extension-owned tool proxying with a separate adapter-owned local
capability channel.

## Evidence

### Copilot extension-owned tools

GitHub Copilot SDK 1.0.11 exposes custom tools with runtime handlers through
`joinSession({ tools })`. The committed probe registers a dynamically described tool
and launches an authenticated Copilot CLI child to invoke it:

```shell
npm --prefix ./extensions/Konclave.HostExtension run spike:sdk-proxy
```

The probe succeeds only when Copilot invokes the extension handler and returns its
exact result. It launches a real authenticated Copilot request and therefore consumes
the account's normal usage allowance; it is explicit spike evidence, not a routine CI
gate. This proves that an extension can own tools. It does not give the
extension a handle to a daemon declared through `mcpServers`; that configuration is
passed to the CLI, which owns the MCP child and routes calls directly.

An extension could therefore spawn the daemon itself, discover every MCP schema,
re-register every tool as a custom SDK handler, and forward every call. That path is
technically feasible, but it makes the Copilot adapter responsible for MCP lifecycle,
schema translation, call cancellation, result conversion, and permission parity.
Future adapters would need equivalent proxy behavior even when their harness already
supports MCP natively.

### Adapter-owned local capability channel

The retired probe exercised a Rust client connecting to a Node-owned Unix socket.
It rejected mismatched profiles and capabilities and exercised reconnection after
adapter restart. Those observations apply only to the historical process model.

## Decision

ADR 0005 originally selected native harness MCP ownership plus a separate
harness-neutral adapter channel. ADR 0008 later superseded that process model with one
per-user local service and thin harness clients.

Use the [adapter SDK contract](../integrations/adapter-sdk.md) for current
authentication, delivery leases and conformance evidence.
