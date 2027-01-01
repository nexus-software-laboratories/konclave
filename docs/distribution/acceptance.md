# Packaged clean-install acceptance

The required `Packaged clean-install acceptance` job operates on downloaded workflow
artifacts, not Cargo build outputs. It extracts two independent client installations,
the standalone relay and A2A gateway, and both Docker-loadable service candidates into
job-private paths.

## Automated evidence

The job proves:

- `relay-bootstrap` creates a verifier-only access document and protected,
  endpoint-bound enrollment source without printing or passing the raw credential;
- one `init` command configures all later session profiles without per-session relay
  variables;
- every extracted client CLI enforces the native UserPresence helper's input bound,
  and Linux/macOS candidates reject UserPresence initialization before creating
  profile state;
- `doctor` recognizes the extracted daemon and plugin and reaches the relay through a
  locally generated certificate chain trusted by the client process;
- one packaged shared-service process hosts independently enrolled profiles and the
  thin plugin contains no daemon;
- two shared-service clients pair through one capability and exchange exact messages
  in both directions;
- both clients exchange and independently activate one exact collaboration-policy
  digest, retain it across service restart, and prove ordinary text cannot authorize
  an autonomous reply through separate interactive and delivery connections;
- an untrusted relay certificate is rejected before the same endpoint succeeds with
  its temporary CA explicitly trusted;
- disconnecting one client, sending while it is offline, and reconnecting replays the
  exact missed message;
- restarting the one service through a second, byte-identical extraction preserves
  profile identity;
- an active pairing can be cancelled without exposing Invitation, JoinProof, Welcome,
  cursor, route, or peer-binding fields;
- native and Docker-loaded relays expose the same enrollment, pairing, delivery, and
  recovery behavior;
- native and Docker-loaded gateways publish the same explicitly enabled Agent Card,
  reject anonymous task access, submit one exact directed request through the
  packaged shared service, observe one policy-authorized response, and expose the
  completed task through GetTask and ListTasks;
- restarting each gateway preserves the SQLite task projection and serves the same
  digest-verified ciphertext object while rejecting range requests;
- relay databases and logs contain neither message plaintext, pairing capabilities,
  nor the protected enrollment record;
- service process arguments and environments contain no relay credential or
  endpoint variables and no tested secret/plaintext sentinels;
- removing extracted installations leaves profile databases intact; and
- Docker cleanup removes the exact relay and gateway containers and both loaded images
  while preserving the pre-run engine baseline.

The test compiles only its CI harness. Every process under test—the CLI, shared
service and its replacement extraction, standalone relay, standalone gateway, and
both container images—comes from the packaged release candidates.

The prerelease publisher consumes the same complete candidate set after this
acceptance job succeeds. It does not rebuild an archive after creating the release
tag.

The required `Installer lifecycle conformance` gate runs on hosted Linux, Windows,
and macOS. It proves owner-only state publication, bounded ZIP and tar extraction,
traversal rejection, host-target selection, legacy raw-extension backup, Windows
owner-session task install/status/uninstall, and failure handling that does not
automatically restart the source after an unhealthy update.

Gateway-container execution uses host-loopback networking only inside the acceptance
harness so the owner-verified Unix local-service socket retains the host account's
kernel peer identity. The released Compose contract is validated separately and uses
a bridge network, host-loopback publication, and an operator-managed TLS reverse
proxy. Acceptance does not weaken socket permissions or bypass peer verification.

The artifact assertion covers the packaged encrypted-object store and HTTP retrieval
boundary. Harness-facing artifact publication remains a separate adapter concern; no
acceptance step fabricates an A2A task artifact that the packaged target did not
publish.

The clean-install job does not test a cross-version schema migration: it restarts a
durable profile through a second extraction of the same candidate. It covers the
documented archive uninstall path by removing both installation roots while
confirming the separate profile state remains. The focused UserPresence component
gate separately constructs an exact authorization-store schema-1 database and proves
its transactional schema-2 migration preserves live state.

The dispatchable `Populated upgrade characterization` runs the source installer on
hosted Windows with immutable release pairs v0.1.28 to v0.1.29, v0.1.28 to v0.1.35,
and v0.1.34 to v0.1.35, using externally supplied profile wrapping keys. The fixture
checks all 17 populated profile databases before and after each switch: the first two
pairs move from schema 23 to 24, while the third remains on schema 24. It checks
retained identities, an active grant's stored claims and issuance identity, a suspended-profile
authorization boundary, conversation history, a pending local delivery notification,
and an exact send retry without duplicate history. An installed client remains alive
across the service switch, reconnects, and obtains the same device identity while
its original active grant remains unchanged. A fourth scenario stops the installer
after the v0.1.35 candidate serves populated profiles and performs message operations,
but before installation state is published. It then checks that reinstalling the
recorded source is refused, restarts the candidate, and verifies its exact retries.
This is process-interruption characterization, not journaled recovery. These scenarios are
not a supported-version matrix and do not prove safe rollback, native key-custody
conversion, independent-start prevention, or power-loss durability. The three
healthy scenarios passed in
[this hosted run](https://github.com/nexus-software-laboratories/konclave/actions/runs/53209297463)
at revision `aa4874602dbb4ab7fde0659779a2e6d59d1b111a`.

## Proprietary Copilot boundary

CI simulates the Copilot host contract around the packaged thin client: registered
SDK tools, authenticated profile attachment, delivery settlement, idle injection
safety, uncorrelated terminal updates that do not enter model turns, and no process launch.
Existing plugin tests exercise session callbacks, slash commands, reconnect, and
safety framing.

The packaged shared-service scenario now verifies the daemon-owned collaboration
boundary without cloud inference. Each logical client opens fresh interactive and
delivery handshakes under one authenticated session key and claims the live delivery
lease. After service restart, uncorrelated text cannot authorize an autonomous turn;
an explicit reply preserves its exact reply chain. Reply-only policies keep that
answer terminal; current local work authority may admit an exact correlated answer
as continuation without another reply. Rust
service tests cover exact directed-request claim, one-use response authorization,
no-response completion, claim renewal, capability negotiation, and crash recovery.
Packaged plugin tests cover exact request authorization, one correlated send, idle
completion, and acknowledgment after the terminal handling outcome. Continuation
tests exercise current work admission, exact answer identity, duplicate refusal,
and idle delivery without a required response tool.

The CI-safe `shared_service_process` test additionally attaches 20 logical clients
with 40 authenticated interactive/delivery lanes and 20 delivery leases to one PID,
proves distinct identities and profile stores, checks process/descriptor/memory
bounds, pairs two profiles, exchanges an offline message and exact reply, restarts the
service, and verifies relay opacity.

The test does not perform browser OAuth against the proprietary Copilot CLI service
and does not request cloud model inference. Those operations require a billed,
interactive external account and produce nondeterministic model output. Konclave's
public protocol, package, local process, and delivery claims do not depend on that
external behavior.

The separate local-only SDK smoke uses the packaged shared client with the current
developer's Copilot authentication. It sends one explicit directed request, permits
one correlated response under the exact active policy, confirms the response remains
terminal, and observes bounded empty delivery watches without another model or tool
turn. Its output is local evidence only and is never uploaded by CI.
