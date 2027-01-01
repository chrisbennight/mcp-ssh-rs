# Operating the service

The initial supported setup is one administrative domain using Linux containers
and POSIX-shell SSH targets. Start with the [disposable tutorial](quickstart.md).
Review the [design preconditions](design.md#non-goals-and-preconditions) before attaching real
hosts. Multiple independent tenants, multiple active replicas, and OAuth login
are outside the initial supported setup.

## Transport and output destinations

`MCP_SSH_TRANSPORT=http` (the default) serves stateless MCP Streamable HTTP.
Expose HTTPS through an operator-managed TLS proxy with a protected connection
to the service. The service's listener itself speaks HTTP; it does not issue or
manage certificates. No gateway is required for this standalone deployment.

`MCP_SSH_TRANSPORT=stdio` uses newline-delimited MCP on stdin and stdout. The
launcher grants account access and owns the process; `MCP_SSH_PRINCIPAL` provides
its audit identity and defaults to `local`. Do not configure an MCP bearer or
gateway identity mode for stdio. Tool arguments cannot change this identity.
The process exits when its input closes, after bounded outcome recording.

Select outputs independently:

| Variable | Values and default |
| --- | --- |
| `MCP_SSH_AUDIT_SINK` | `stdout`, `stderr`, or `file:<path>`. HTTP defaults to stdout; stdio requires an explicit file. |
| `MCP_SSH_LOG_SINK` | `stdout`, `stderr`, or `file:<path>`. Defaults to stderr. Stdio refuses stdout. |

The service rejects shared audit and diagnostic destinations, including file
aliases, and opens required outputs before accepting requests. Files append;
new files use private permissions on Unix. The operator owns directory creation,
rotation, storage capacity, and retention. A successful flush is not a disk
synchronization or collector acknowledgement. `RUST_LOG` affects diagnostics
only. Keep destinations separate when redirecting process file descriptors too.

Stdio does not open an HTTP listener unless an operator surface, evaluator,
or HTTP file origin is configured. Optional human review uses the same separately authenticated
HTTP operator surface; configure its reachable dashboard URL and TLS proxy
when remote access is needed. `--healthcheck` is for deployments with an HTTP
listener, not a stdio-only process.

## File transfer

Configure `MCP_SSH_FILE_ORIGIN` for the HTTP byte channel, or
`MCP_SSH_FILE_ROOT` for local stdio file references.
Set `MCP_SSH_MAX_TRANSFER_BYTES` to override the 2,000,000,000-byte default.
For network transfers, `MCP_SSH_FILE_STAGING` selects writable disk-backed staging
storage; local mode uses the shared root. `MCP_SSH_TRANSFER_TIMEOUT_SECONDS`
sets the transfer deadline (default 1800 seconds). See
[file transfers](file-transfers.md) for tool arguments, gateway integration,
storage bounds, and interrupted-write recovery.

## Command output

Set `MCP_SSH_OUTPUT_MAX_BYTES` to change how much is captured and returned from
each output stream (default 16777216 bytes). Set
`MCP_SSH_DELIVERED_RESULTS_MAX_BYTES` to change how much memory holds delivered
results for reading again (default 67108864 bytes). See
[command output](file-transfers.md#command-output) for memory use.
`MCP_SSH_AUDIT_OUTPUT_MAX_BYTES` sets how much of each stream the audit record
stores (default 1048576 bytes).

## Work limits

Each value is a positive whole number, read at startup. A value that is invalid
or contradicts another stops startup with a message naming the setting.

| Setting | Default | What it limits |
| --- | --- | --- |
| `MCP_SSH_COMMAND_MAX_BYTES` | 131071 | Size of a command as sent, after quoting for the target's shell. |
| `MCP_SSH_SESSION_LIFETIME_SECONDS` | 86400 | Time from opening a session until it refuses new work. |
| `MCP_SSH_APPROVAL_DECISION_SECONDS` | 3600 | Time a person has to answer a request. |
| `MCP_SSH_APPROVAL_COLLECTION_SECONDS` | 900 | Time the agent then has to use an approval. |
| `MCP_SSH_APPROVALS_WAITING_PER_SESSION` | 4 | Requests one session may have waiting for an answer. |
| `MCP_SSH_FILE_REFERENCE_SECONDS` | 300 | Time a file reference lasts once issued, and again once its file is complete. |
| `MCP_SSH_FILE_SLOTS_PER_PRINCIPAL` | 4 | Files one caller may have in transfer storage. At most `MCP_SSH_FILE_SLOTS`. |
| `MCP_SSH_FILE_SLOTS` | 16 | Files all callers together may have in transfer storage. |

The default command size is the longest single argument Linux accepts with
4 KiB memory pages. A larger value helps only if every target accepts longer
commands: others fail to start them, and OpenSSH drops a connection that sends
a packet over 256 KiB.

When local review is enabled, a session must last at least as long as the
decision and collection times together. A file whose upload waits for approval
keeps its reference, and its slot, until that approval can no longer be used.

A session that expires does not stop a command that is already running. The
command keeps its connection and the session keeps its slot until the command
ends. For ten minutes after that, the owner can still read results with
`ssh_poll`, unless newer sessions need the slot. They can also stop the command
with `ssh_cancel` or `ssh_close_session`.

## Choose authentication explicitly

Standalone authentication is the default for HTTP. Set
`MCP_SSH_AUTH_MODE=standalone` explicitly if desired. Supply:

| Variable | Meaning |
| --- | --- |
| `MCP_SSH_BEARER` | A generated MCP token of at least 32 visible ASCII bytes. |
| `MCP_SSH_PRINCIPAL` | The fixed MCP identity; defaults to `local`. |
| `MCP_SSH_OPERATOR_PASSWORD` | Optional operator surface: a different generated password, 32–1024 visible ASCII bytes. Required when local review is enabled. |
| `MCP_SSH_OPERATOR_NAME` | Browser login name and approval identity; defaults to `operator`. |
| `MCP_SSH_DASHBOARD_URL` | The approval page URL clients should present to the operator. Required when local review is enabled. |

Names are labels, not secrets. Do not use a credential value as an identity.
The service rejects a name equal to either configured standalone credential.
The dashboard uses HTTP Basic authentication; publish plain HTTP only through
loopback for a local setup. Use authenticated TLS termination for remote access,
with a protected hop to the service. Restrict access to container environments
and the host's Docker socket because they expose deployment credentials.

`MCP_SSH_AUTH_MODE=gateway` enables sign-in through a gateway. It requires
`MCP_SSH_GATEWAY_BEARER_CURRENT`. Callers that send only this bearer all count
as one caller, `shared-key`, and share its sessions and session limit. Configure
`MCP_SSH_PROXY_BEARER_CURRENT` only when using the separately authenticated
operator surface. The authenticated dashboard proxy supplies its separate bearer
and the operator identity header configured by `MCP_SSH_OPERATOR_HEADER`
(default `x-mcp-operator`), stripping caller-supplied identity headers first.
Optional `MCP_SSH_GATEWAY_BEARER_PREVIOUS` and
`MCP_SSH_PROXY_BEARER_PREVIOUS` support a rotation overlap. Gateway and
standalone settings cannot be mixed. A failed gateway never enables standalone
authentication.

Gateway mode can also accept an Authentik access token as the MCP
bearer. Set all four of these, or none:

| Setting | The RS256 token must have |
| --- | --- |
| `MCP_SSH_AUTHENTIK_ISSUER` | exactly this `iss` |
| `MCP_SSH_AUTHENTIK_JWKS_URL` | a signature from a key in this key set |
| `MCP_SSH_AUTHENTIK_AUDIENCE` | this value in `aud` |
| `MCP_SSH_AUTHENTIK_ACTOR` | this outermost `act.sub`, the gateway that exchanged the token |

The token's `sub` is the caller. Sessions belong to that name.

The authenticated MCP control route accepts request bodies up to 256 KiB plus
six times the [command size limit](#work-limits), so that any allowed command
fits however JSON escapes it. It allows ten seconds to read a body, and admits
at most 64 requests concurrently.
At most 32 of those requests may be `ssh_poll` calls, leaving capacity for other
control operations while clients wait for runs to finish.
It returns HTTP 413 for excess bytes, 408 for a body-read timeout, 400 for a
body transport error, or 503 when request capacity is occupied. Capacity is
released when responses are consumed or dropped, including cancelled requests.
The body and overall concurrency limits apply before MCP dispatch; polling is
classified from the bounded request body. The other limits here are fixed.
They do not limit command runtime or the
separate streaming file-byte routes; see [file transfer limits](file-transfers.md#limits-and-outcomes).

Required audit acknowledgements run on bounded blocking workers. Request state
work and completion recording have separate capacity limits, and async handlers
wait without occupying runtime threads. At capacity, new request state work is
refused; completion recording waits for a slot. A caller disconnecting does not
free a slot while its synchronous worker is still running. A slow sink still
serializes ledger operations and can increase response latency; inspect the
configured audit destination when requests report capacity pressure.

Work waits for a slow audit write and continues once it is confirmed. After ten
seconds the service logs a warning and refuses new work, saying why, until that
write finishes. When a write fails, the request is refused with the system's
reason and the error is logged; the next request tries again, so no restart is
needed. A record cut off by a failure ends with `<incomplete audit record>` on
its own line, which is not valid JSON. If the service stops first, an audit file
keeps the cut-off text as it is, and the next start puts its first record on a
new line. Output of a command that finishes meanwhile is kept and recorded when
records can be written again.

## Process-local audit retention

The process-local audit view keeps at most 4096 entries and 16 MiB of encoded
readable evidence. Content expires after an hour or earlier under byte pressure.
Older commitments are folded into a checkpoint; verification reports the retired
prefix explicitly. These fixed process limits do not configure retention at the
deployment's audit sink or historical reader.
An outcome larger than the readable budget still crosses the configured
recording boundary and is retained locally only as a commitment.

Active approval and execution proofs have separate limits of 1024 proofs and
16 MiB of encoded evidence. Exhaustion refuses new authority before its audit
write. Existing executions can still record completion; releasing their run or
pending approval releases the associated proof. Cancelled, unused receipts do
not keep capacity occupied. Admission and reclamation use the same ledger lock.
If approval recording encounters capacity or sink failure, its human answer
remains available for retry within the original expiry; execution still requires
successful recording.

Evaluation identifiers and evaluated-decision indexes retain at most 65536
entries for the process lifetime. Further new evaluations receive HTTP 503;
ordinary SSH work remains available. Existing identifier-conflict and decision
deduplication behavior is preserved after readable evidence expires. Restarting
starts a new process-local ledger; durable evidence remains the sink operator's
responsibility.

For a repeatable local memory measurement, run
`cargo test --all --all-features --locked retention_memory_benchmark -- --ignored --nocapture --test-threads=1`.
It reports retained content, commitments, all auxiliary indexes, and process RSS
over sustained synthetic work. Encoded evidence budgets are not exact RSS limits:
Rust containers, active readers, and allocator overhead also use memory.

## Add a host

Set `MCP_SSH_REGISTRY` to a JSON file. The tutorial generates a working example
in `.quickstart/registry.json`. Each host names its SSH address, pinned public
host key, and roles. A role names a target account and a credential reference.

```json
{
  "example": {
    "address": "host.example:22",
    "host_key": "<verified OpenSSH public host key>",
    "roles": {
      "readonly": {"user": "mcp-read", "credential": "example-read", "access_class": "read_only"}
    }
  }
}
```

Replace the address, key, and account with your configuration. Obtain the host
key through an authenticated administrative channel; an unauthenticated
`ssh-keyscan` result alone does not establish who owns the key. A changed pin
causes connection refusal until you verify and configure the replacement.

Inject the role's unencrypted OpenSSH private key as
`MCP_SSH_CREDENTIAL_EXAMPLE_READ`. References are uppercased and non-alphanumeric
characters become underscores after the `MCP_SSH_CREDENTIAL_` prefix. References
that collide after this conversion are refused at startup. See
[RSA credentials](#rsa-credentials) if using RSA.

Create target accounts and their permissions separately. Give each role only
the target permissions it needs, and verify a privileged operation fails under
the restricted account. A role named `readonly` does not configure the target
account or prevent writes by itself. Do not grant Docker-socket or unrestricted
sudo access to a role intended for diagnosis.

Set every account's `access_class` to `read_only` or `privileged`; the service
rejects missing or unrecognized classes. Discovery returns that configured class.
Include `host`, `role`, and `access_class` when opening, executing, polling,
inspecting, cancelling, or closing a session. The arguments must match the configured account and the
session; they let an upstream gateway make an account-access decision.

### RSA credentials

RSA credentials must be unencrypted OpenSSH keys accepted by AWS-LC
(2048–8192 bits), and the target must support `rsa-sha2-256` or `rsa-sha2-512`.
The public key can still have the `ssh-rsa` format label. Legacy SHA-1
authentication signatures are refused; use a SHA-2-capable server or an
Ed25519/ECDSA credential instead. OpenSSH describes the distinction in its
[8.8 release notes](https://www.openssh.com/txt/release-8.8).

## Local review and configuration changes

Set `MCP_SSH_REVIEW` to `disabled` (the default), `all`, or `privileged`.
The setting controls local human review for configured accounts. Privileged
review holds every command on an account marked privileged; it does not inspect
command text. An upstream gateway separately decides account entitlement.
Neither local approval nor an agent's requested class grants target permissions.

Registry, review, credentials, and bearer configuration are read at startup.
Restart after changing them. Restart loses active sessions, runs, and pending
approvals; it does not undo commands already sent to a target. For standalone
credential rotation, stop new requests, restart with new credentials, and
update the corresponding client or browser login. Keep MCP and operator
credentials separate throughout rotation.

`MCP_SSH_LISTEN` defaults to `0.0.0.0:8080` inside the container. Limit the host
port publication explicitly, as the tutorial does. `MCP_SSH_TRUSTED_HOSTS` adds
configured authorities to the MCP transport's loopback Host allowlist. Do not
turn that guard off to resolve a proxy configuration problem. `/healthz` is
liveness only; it does not establish usable credentials, a reachable SSH
target, or available token signing keys.

## Approvals and recovery

Use a session purpose that tells the operator what work is intended. A held
command returns an approval URL if configured. Review the actual arguments and
target before approving. After approval, resubmit that held command once to
collect the decision. If execution is still running, use `ssh_poll` with the
returned run identifier. It shows the output so far, and a finished result can
be read again. If a response is lost, call `ssh_progress` without `run` to list
the session's runs instead of executing again.

`ssh_progress` returns immediately with run state, time since registration, stream byte
counts, transfer bytes read, and cancellation status. It does not show output;
use `ssh_poll` to read it. Transfer bytes count
source reads, not confirmed remote writes.

`ssh_cancel` records an explicit cancellation request for an owned run. For a
command, the reader sends SSH TERM and continues observing the channel. A
`signal_sent` response means the signal request was sent; SSH servers may ignore
it, and it does not prove termination. Use progress and the eventual poll result
to learn what happened. For a transfer, cancellation stops the local worker;
remote requests already sent may still finish and uploads may be partial.
Cancelling an MCP wait alone leaves the operation running. Closing a session
remains the way to close its connection and all associated work.

If a connection ends with an unknown execution outcome, inspect the target or
ask its administrator before repeating a consequential operation. An expired
or restarted session needs a new session; an approval does not survive restart.
See [work limits](#work-limits) for how long sessions and approvals last.

The session limit defaults to 32 per authenticated principal. Set
`MCP_SSH_SESSIONS_PER_PRINCIPAL` to a positive decimal integer to override it,
then restart the service. Zero, blank, malformed, and out-of-range values prevent
startup. The setting applies to HTTP and stdio. Clients sharing one identity
share its allowance; raising it increases the resources that identity can hold.
Connection attempts reserve a slot before retrieving credentials or dialing.
Failed or cancelled attempts release it. Credential retrieval, SSH transport
setup, and authentication share a fifteen-second setup deadline.

When your allowance is full, close an unused session with `ssh_close_session`
and the session's original `session`, `host`, `role`, and `access_class`.
The refusal reports your allowance and this recovery call. Expired sessions
with no command running give up their slots when a new session is opened, and
housekeeping disconnects their SSH connections. Do not close a session whose
running work you need to preserve.

## Inspect and end sessions

In the dashboard, open **Hosts** for account-level work counts across all held
sessions. These totals are calculated before the session list limit. **Sessions**
can filter by host, account, principal and current activity, including running,
awaiting decision, waiting for agent collection, and no active work. Each row
shows the latest retained requested operation, usable expiry and the principal's
slot usage across all hosts. Open a row
to inspect its command requests, outputs, approval, and expiry.

**Activity** uses the same operation list globally and within a session.
Expand a short preview to inspect exact arguments, file-operation fields,
retained output, approval evidence, and advisory assessments. The session context
contains approval and expiry information and the existing session controls.

**Current service** reads retained process-local evidence and observes running
work without collecting its result or extending session idleness. Visible
current pages update automatically; pause updates to read, or apply pending
changes after inspecting an expanded operation. **Saved history** reads the
configured log service. **Audit events** retains the individual-record view.
Sources and missing evidence are labeled explicitly.

Search literal command arguments, intent, purpose, paths or recorded identifiers.
Use **More filters** to narrow by account, request, run, session approval,
approval status or advisory assessment. Choose whether the time range selects
requests or completions. Saved run lookup depends on a recorded completion association through the fixed observation cutoff; an unresolved association is reported as incomplete, and later evidence is not imported into an earlier observation. Output contents are not searched. Scope chips remove
one filter at a time. **Refresh time range** starts a new observation.

Retries waiting for a human answer and the agent's later collection stay on one
operation. A subsequent independent execution remains a distinct operation.
Live state filters select across retained metadata before limiting the page.
Saved state and identifier searches examine at most 100 source records per page;
continue to older operations when offered. Identifier matches appear on the page
of their newest matching evidence. Current waiting, running and expired states
cannot be established from saved records. Missing evidence and unknown outcomes
have separate labels. Current evidence remains limited by retention and restart;
missing saved history does not disable current session controls.

File operations show typed metadata, directory entries and transfer details when
recorded. Names withheld by earlier versions, incomplete listings and unavailable artifact access are
explicit. An operator evidence export does not grant access to an agent's file
reference or retrieve remote file contents.

**Reusable views** exports a versioned filter definition for later import.
Recurring views reopen a relative time range; fixed investigations preserve the
source and observation bounds. Fixed current-service observations depend on the
same service instance. Device storage is optional, scoped to the signed-in
operator and cleared with **Reset remembered views**. View links and definitions
remain subject to dashboard authentication.

**Export evidence** prepares a selected operation, the displayed page identities,
or a filtered time range as JSON, CSV or a text report. Retained output previews
require an explicit choice. Preparation is bounded to 500 operations, 2 MiB,
25 source pages and 15 seconds, with two preparations at a time. The preparation
status and file manifest distinguish ready, incomplete and limit-reached results;
missing identities and source failures remain explicit. The file includes its
query, provenance, coverage and original record digests. It is an operator
projection rather than a full audit archive or full-chain verification. Downloads
have a response content digest and are not cached; a prepared browser download
expires after five minutes. CSV cells neutralize spreadsheet formulas.

To recover a slot, open **End session…**, check the target and owner, and confirm.
The session is removed and its SSH connection is disconnected. Running commands
may be interrupted; detached remote processes may continue. The recorded event
names the operator who ended the session. **Revoke session approval** only changes
approval for future commands; it does not end the session or release its slot.

## Review requests and session approvals

**Review** separates Needs approval, Session approvals and History. Requests
show waiting age and a server-observed decision deadline, with oldest-first or
expiring-first ordering. Notification fragments still select the exact request.
Pending requests start expanded. **Approve once**, **Refuse** and **Approve
session** are direct actions in the same row, with the session duration always
visible and the remaining session lifetime selected by default. Shorter durations
remain available. The current usable session time is shown separately because
idle expiry can occur before the approval deadline.

After a decision, the page reads the recorded answer and offers an explicit Next
request link. Session approvals show current work, effective remaining time,
latest retained operation, grantor and uses observed in retained evidence. Quiet
approvals exclude running work, pending decisions and usable approvals awaiting
agent collection. Expiring approvals use a displayed ten-minute threshold.

Grant, replacement and withdrawal records join retained decision history. Natural
expiry is labeled as inferred from a recorded deadline; a missing transition is
not described as a human withdrawal. If recording a new session approval fails,
that grant does not become active. If recording a completed withdrawal fails,
the withdrawal remains effective and the operator sees the recording failure.
History in this tab is the bounded service view; use saved audit events for older
records. These history reads do not depend on the optional log service.

Visible Review, Hosts and Sessions views refresh observations and support pause,
resume and applying pending updates. Review requests receive new arrivals while
expanded; confirmation-message focus does not stop the queue. Chosen session
approval durations and collapsed requests survive updates. Focused controls and
other open inspection details hold changes for explicit application. Returning
to a restored page or visible tab refreshes its observation. Failed or timed-out
reads retain the last observation with an unavailable message and allow another
refresh. Counts describe service work rather than host health.

## Operational metrics

Set `MCP_SSH_METRICS_BEARER` to enable `GET /metrics` on the configured HTTP
listener. It uses OpenMetrics text format and requires its own bearer
credential, distinct from agent, operator, and evaluator credentials. Use a
secret reference in deployment configuration and present the credential through
an authenticated monitoring client. `MCP_SSH_PREVIOUS_METRICS_BEARER` supports
rotation. Protect network requests with the deployment's TLS proxy.

The route is absent when unconfigured. Enabling it in stdio mode also starts
the HTTP listener; stdout remains reserved for MCP. Responses use `no-store`.
There are no caller-defined metric labels: account names, principals, commands,
paths, intent, and credential values are omitted.

| Measurement | Metric |
| --- | --- |
| Complete connection setup, including failed or cancelled attempts | `ssh_connection_setup_seconds` histogram |
| Each ledger lock acquisition during recording, including approval checks | `ssh_audit_lock_wait_seconds` histogram |
| Preparing an entry, including evaluation lookup, digest and retention reservation | `ssh_audit_prepare_seconds` histogram |
| Required sink acknowledgement | `ssh_audit_ack_seconds` histogram |
| Records refused because the audit sink failed or stalled | `ssh_audit_failures_total` |
| Operation readers still executing | `ssh_active_runs` |
| Session, state-worker, and HTTP control capacity refusals | `ssh_admission_refusals_total` |
| Successfully completed logical transfer bytes | `ssh_upload_bytes_total`, `ssh_download_bytes_total` |
| Transfer and local-input reserved allowances | `ssh_storage_reserved_bytes` |
| Reserved transfer items and local input snapshots | `ssh_storage_items`, `ssh_local_input_snapshots` |

Use rates of completed-byte counters to observe transfer throughput over a
window. They advance on successful completion and do not measure instantaneous
network traffic or failed partial writes. Storage metrics report quota charges,
not physical filesystem usage. The acknowledgement histogram measures only
the sink call, including its writer queue. Compare lock waits, preparation and
acknowledgement separately. A duplicate completion usually stops before
the lock, and preparation can fail before delivery. These histograms exclude
worker scheduling and do not measure the full request duration.
Measurements reset on restart and supplement the audit record and diagnostics.
The exporter uses the [official Rust Prometheus client](https://github.com/prometheus/client_rust).

## Logs and optional integrations

Collect the configured JSON audit destination with appropriate access control
and retention. Command arguments, identity labels, and output
can contain sensitive operational data. The process-local chain is not durable
storage or a restart-spanning history. See the [recording design](design.md#audit-and-evaluation).

Configure `MCP_SSH_AUDIT_QUERY_URL` and `MCP_SSH_AUDIT_LABELS` together to enable
Loki history. Labels are an explicit JSON object, such as
`{"app":"ssh-service","stream":"audit"}`, matching the deployment's collector.
Without the pair, historical pages report the durable source unavailable.
Authenticated remote Loki access requires a separately protected adapter.
`MCP_SSH_NOTIFY_URL`, together with `MCP_SSH_DASHBOARD_URL`, enables an optional
approval-notification webhook. Neither integration is required for the tutorial.
These outbound integrations and signing-key discovery support verified HTTPS
as well as protected internal HTTP. See [outbound connections](outbound-connections.md)
for certificate trust and private CA configuration.

An optional evaluator may append advisory evidence using
`MCP_SSH_EVALUATOR_BEARER_CURRENT` and `MCP_SSH_EVALUATOR_NAME`, with an optional
previous bearer for rotation. It cannot execute or approve commands. Its
credentials must be distinct from both MCP and operator credentials.
