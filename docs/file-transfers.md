# File transfers and command output

`ssh_download` reads a binary file from the SSH target and returns a file
reference. `ssh_upload` accepts a file reference and writes its bytes to the target
through SFTP. Neither tool accepts or returns inline file contents or base64.
The target must support SFTP as well as SSH.

Both tools require the session's `host`, `role`, and configured `access_class`,
plus `session`, an agent-supplied `intent`, and an absolute remote `path`.
Uploads also require `source` and an explicit `overwrite` boolean. With
`overwrite=false`, an existing target file causes failure. With `true`, the
existing file is truncated and replaced. Target account permissions still
control access; the service does not change ownership, modes, or confinement.

File tools follow symbolic links, in any part of the path, as ordinary commands
do. An upload with `overwrite=true` writes to the file a link points to and
leaves the link in place. If that file is missing, it is created, as shell
redirection would. With `overwrite=false`, a link counts as an existing file
even if it points to nothing. When the target's path for an uploaded file
differs from the one requested, the result's `stdout` names the file written. A
loop of links fails. Review and the audit record's request show the path as
requested, not where links lead.

Optional human review applies by account, exactly as for commands. An upload
approval binds the destination, byte count, SHA-256 content digest, replacement
choice, and stated intent. A gateway may remap an unchanged upload to a new
private URI without invalidating that content identity. Changed bytes require
a new approval. A command cannot redeem a file-operation approval.

## HTTP byte channel

Set `MCP_SSH_FILE_ORIGIN` to the origin from which the client or gateway can
reach this service's byte routes, for example `https://ssh.example.org`.
The origin must have no credentials, path, query, or fragment. Configure the TLS
proxy to forward `/files/bytes/` as well as `/mcp`. The service does not fetch
arbitrary caller-supplied URLs.

The adapter uses the same upstream protocol as Waygate:

- `files/authorizeUpload` accepts optional name, media type, exact size, and
  SHA-256 digest and returns a `FileValue` plus an HTTP `PUT` descriptor.
- The client sends bytes using the descriptor's separate credential header.
  Uploads become available only after complete size and digest validation.
- The caller passes the returned URI as `ssh_upload.source`. Its network tool
  schema marks that string with `x-mcp-file` and upload-only transfer mode,
  and advertises the configured maximum transfer size.
- `files/authorizeDownload` resolves an owned reference to a `FileValue` and
  HTTP `GET` descriptor. The descriptor includes exact size and digest metadata.

Descriptors are for client or gateway runtime use; their credentials must not
be passed into model context. Each credential starts one byte transfer and
cannot authenticate MCP requests. A failed download can obtain a new credential
for the same immutable reference before it expires. References and authorization
requests are bound to the authenticated MCP principal. Byte routes authenticate
the separate transfer credential.

Waygate retains responsibility for its public file storage, grants, helper,
and policy. The SSH service implements the small upstream adapter. All returned
download authorizations carry the `secret` sensitivity hint so the gateway can
apply its shorter retention policy.

Stdio control can also use this HTTP byte channel: configuring the origin opens
the service's HTTP listener for byte routes. This supports an upstream whose MCP
control transport is stdio but whose gateway transfers bytes over HTTP(S).

## Temporary S3 links

Clients without storage credentials can opt in to S3 for individual file
transfers. Set `MCP_SSH_FILE_ORIGIN` as above to keep native files available.
To enable the additional tools, set these server environment variables.

- `MCP_SSH_S3_ENDPOINT` is the HTTPS origin of a path-style S3 service.
  HTTP is accepted only for loopback IPs. An optional
  `MCP_SSH_S3_SIGNING_ENDPOINT` selects a client-reachable origin for the
  same store.
- Set `MCP_SSH_S3_REGION`, `MCP_SSH_S3_BUCKET` and `MCP_SSH_S3_PREFIX`.
  Use a private prefix dedicated to the service and configure object expiry.
  The storage provider must support single PUTs at the configured file limit.
- Supply `MCP_SSH_S3_ACCESS_KEY_ID` and `MCP_SSH_S3_SECRET_ACCESS_KEY` from
  the deployment's secret store. Limit read and write access to that prefix.

Call `prepare_upload` with `name`, `size` in bytes, lowercase hexadecimal
`sha256` and optionally `mimeType`. Send the raw bytes to `upload.url` with
the returned method and headers. Pass the returned `file` object as
`ssh_upload.source`. If approval is pending, keep the same reference. The
server stages and verifies the original before review. Later changes to the
object cannot change the staged bytes. If staging failed, start with a fresh
reservation. If a remote write is uncertain, check the run and inspect the
target with [file metadata and checksum tools](#metadata-listings-and-checksums)
before deciding whether another write is needed.

For downloads, specify `s3: true` on `ssh_download`. Pass its completed
`file` object to `prepare_download` as `{"file": ...}`. Use the resulting
`download` grant to GET the bytes and verify them against `file.size` and
`file.sha256`. Repeat `prepare_download` for that snapshot until the
reference expires, including after a failed publication.
An in-progress publication can finish after that window. Its first success
starts a fresh window. Renewals do not extend it.
Reissuing the remote read could retrieve different content.

Grants appear in `structuredContent` and include `method`, `url`, `headers`
and `expires_in_seconds`. They are reusable for two minutes. Keep them out
of logs. Object retention is independent of grant and reference expiry.
S3 downloads occupy a staging slot until reference expiry. Native files
cannot be exported through `prepare_download`.

## Local stdio references

For a stdio-only setup, set `MCP_SSH_FILE_ROOT` to an existing shared directory
instead of configuring a file origin. This option is accepted only with stdio
and cannot be combined with `MCP_SSH_FILE_ORIGIN`. File references refer to the
service's filesystem; a container launcher must mount the shared directory.

`ssh_upload.source` is then a `file://` URI inside that directory. Inputs must
be regular files. Descriptor-relative opens refuse symbolic links, including
links in parent directories, and snapshot the bounded bytes before review.
The launcher owns this local authority; tool arguments cannot select another
MCP principal.

Downloads are published as private files in a service-owned
subdirectory. Completed staging files are renamed into place without copying their
contents. Local staging uses the shared directory filesystem. The result carries
a `file://` URI that the launcher can open without sending its bytes through MCP. Publication exposes the final filename
only after the complete file has been written. Expiry and orderly shutdown
remove generated files; user input files are not removed. A forced process exit
can leave the private staging directory for operator cleanup.

Local mode has no HTTP file descriptors or upload annotation. A gateway needing
the network file protocol should use `MCP_SSH_FILE_ORIGIN` with its upstream.

## Metadata, listings, and checksums

`ssh_file_info` accepts `stat`, `list`, or `checksum` with the session account,
intent, and absolute remote path. It uses the same review and run workflow as
other file work and does not require a file byte channel. Results appear under
`info` when the run completes; poll a still-running operation.

`stat` and `checksum` describe the file a link points to. A listing describes
each link in the directory as a `symlink` rather than following it. A listing
has no limit on the number of entries. If its encoded entries exceed
`MCP_SSH_OUTPUT_MAX_BYTES`, it stops there and sets `truncated`. The audit
record keeps at most 64 KiB of a listing and marks a shorter copy as truncated.
Metadata includes the file type, optional byte size, permission bits, and
modification timestamp reported by the peer.

Checksums stream SHA-256 without publishing or returning file content. The
`MCP_SSH_CHECKSUM_MAX_BYTES` setting defaults to 64 MiB and the existing file
operation deadline also applies. A growing file is refused when the byte limit
is exceeded. Read-ahead is bounded by that limit plus one byte to detect an
oversized file. The digest describes the bytes observed during the read; concurrent
remote modification is not a filesystem snapshot.

## Staged replacement

For `ssh_upload`, supply `staging_path` and `overwrite: true` to request staged
replacement. The temporary path must differ from the destination and be on the
same filesystem. Both paths and the content identity are included in review. The
service checks for version 1 of
[OpenSSH POSIX rename](https://github.com/openssh/openssh-portable/blob/HEAD/PROTOCOL)
before creating the temporary file; an existing temporary path is refused.

Staged uploads allow up to eight outstanding writes of at most 64 KiB each
(512 KiB of scheduled data). Peer limits can reduce the chunk size. The service
waits for every write and the close acknowledgement before requesting replacement.
The new file requests mode 0600 and does not preserve the previous file's mode
or ownership. If the destination is a link, the file it points to is replaced
and the link stays. The temporary file is still created at `staging_path`, and a
rename cannot cross filesystems, so if the link leads to another filesystem, use
the real destination path instead. This provides the peer's POSIX rename
visibility semantics, not an fsync or crash-durability guarantee. Uploads
without `staging_path` keep the ordinary direct-write behavior.

Cancellation, a deadline, or connection loss can leave the named temporary
file. A lost rename acknowledgement, including cancellation or a deadline during
replacement, reports `replacement_unknown`: inspect both paths before retrying.
Local cancellation status remains available separately in progress.
Failed cleanup reports `staging_cleanup_failed`;
the service does not claim that removal succeeded. No mutation is replayed
automatically.

## Limits and outcomes

File contents stream through private disk snapshots with bounded application
buffers. Configure the maximum size with `MCP_SSH_MAX_TRANSFER_BYTES`, a positive
decimal byte count. The default is **2,000,000,000 bytes (2 GB)**. The same ceiling
applies to HTTP uploads, SFTP transfers, and local input snapshots. Invalid or
unsupported values prevent startup; size is enforced while reading even when a
sender omits its size. Command-output retention limits are unchanged.

Network staging uses `MCP_SSH_FILE_STAGING`, defaulting to the process temporary
directory (`TMPDIR`, or `/tmp`). Local mode stages inside the configured shared
root so publication can rename the completed file on the same filesystem. Mount
disk-backed writable storage for large transfers: a `tmpfs` or memory-backed container mount still consumes memory.

Storage reserves a full file allowance for each pending, receiving, or ready item,
up to the file slots per principal and overall in [work limits](operations.md#work-limits).
At the default settings, that is 8 GB per principal and 32 GB overall. Local
input snapshots have a separate
limit of sixteen retained inputs, allowing another 32 GB in local mode. These are
logical admission limits, not preallocated physical space or a guarantee of free
disk space; disk-full errors fail the transfer. Filesystem overhead and other
processes' storage are outside these budgets.

Unstarted authorizations expire with their [reference](operations.md#work-limits). Once a transfer starts,
`MCP_SSH_TRANSFER_TIMEOUT_SECONDS` bounds HTTP upload, local input snapshot, and
SFTP operation duration. It defaults to 1800 seconds and accepts positive integers
up to 86400. Completed references receive a fresh window of the same length.
Storage that has expired or been released remains charged while an active
service consumer still holds it. This includes local outputs being copied into
new input snapshots.

Transfer storage is a buffer for moving bytes, not an archive. A reference from
`files/authorizeUpload` is released as soon as an `ssh_upload` using it finishes
writing to the target, so its slot is free for the next upload. A successful
upload's result does not return its source. A reference whose upload fails,
times out, or is refused stays usable until its window ends, and one
waiting for approval until that approval can no longer be used,
so an investigated retry does not need the bytes sent
again. A released reference cannot be used again or downloaded; supply the file
again to place it on another target. Download references
are not released by serving as an upload source. Instead, each native network reference is released once
an HTTP fetch has sent all of its bytes, so a gateway that copies a result's
file frees the slot for the next download. A fetch that fails or disconnects
early keeps the reference, so a new descriptor can retry it. Bytes a client
loses after all of them were sent cannot be fetched again. Fetch a reference
last if you also want to place it on another target. Local stdio outputs are
read from the shared directory rather than fetched, so they last until their
window ends. The trusted
stdio launcher controls the shared filesystem; files or descriptors it retains
independently are outside the service’s storage accounting. Operators
must also bound HTTP connection lifetime at their TLS proxy, including slow GET
consumers. Choose the operation timeout and proxy limits for the expected file
sizes and link speeds.

Network files and local input snapshots are unlinked immediately after opening
and disappear when their last descriptor closes, including process exit. Local
output staging files remain private until publication. Published local files are
removed on expiry and orderly shutdown; failed expiry cleanup is logged and keeps its reservation for another cleanup
attempt. After a forced exit, an operator may remove the private `.mcp-ssh-*`
output directory belonging to that stopped process. Do not remove another live
process's directory or user input files.

SFTP work uses the existing run tracker, survives a cancelled MCP call, and can
be polled with `ssh_poll`. Use `ssh_progress` for counters, or `ssh_cancel` to
request cancellation. Cancelled uploads may have partial remote writes; inspect
the outcome before retrying. File operations have a bounded runtime. Failure or
interruption can leave a direct remote upload partial. Staged replacement
has the explicit behavior described above. An unknown result must be investigated before repeating an
upload. The service never automatically replays a mutation.

Downloads default to eight read chunks of up to 64 KiB in flight or awaiting
delivery, a 512 KiB read-ahead budget independent of file size. Set
`MCP_SSH_SFTP_READ_AHEAD` before startup to an integer from 1 through 64 to tune
that window. The maximum schedules up to 4 MiB per active download. Larger
windows can help higher-latency links and increase memory use; they do not
guarantee higher throughput. Invalid values prevent startup. Negotiated peer
limits can reduce chunk size. Responses are validated and delivered in offset
order, including short reads; a slow consumer stops further requests once that
window is occupied. Protocol framing and SSH have separate bounded buffers.
Direct uploads retain the dependency writer's acknowledgement pipelining.
Staged replacement uses bounded acknowledged writes before rename.
See [local performance measurements](performance.md) for repeatable scheduling
and backpressure fixtures.

## Command output

Command output is returned inline as text and does not use a byte
channel. Everything captured is returned. `MCP_SSH_OUTPUT_MAX_BYTES` sets how
much is captured from each stream and defaults to 16 MiB (16777216). The result
reports the total bytes produced and sets `truncated` when a command produced
more than that. Bytes that are not valid UTF-8 are replaced, so inline text is
not an exact copy of binary output.

While a command runs, `ssh_poll` returns the output so far with the outcome
`still_running`. A finished result can be read again until its session is closed
or [forgotten after expiry](operations.md#work-limits).
Delivered results from all sessions share `MCP_SSH_DELIVERED_RESULTS_MAX_BYTES`
(default 67108864 bytes); when they exceed it, the oldest are dropped and
reading one says so. A result larger than the whole budget is delivered once.
Results nobody has read are never dropped to make room and do not count toward
that budget, so size both settings with concurrent commands in mind. The audit
record stores at most `MCP_SSH_AUDIT_OUTPUT_MAX_BYTES` of text per stream, 1 MiB
by default, and marks a shorter copy as truncated. Output is returned and
recorded as produced; it is not checked for secrets.

A gateway in front of this service must accept responses of this size. Results
carry output as both text and structured content, and JSON escaping adds to it.

For binary output or more than the limit, have the command write a file on the
target and fetch it with `ssh_download`.

## Transfer failures

Transfer failures return `transfer_failed` with a bounded cause such as
`not_found`, `already_exists`, `too_large`, `publication_unavailable`, or
`worker_stopped` for an unexpectedly terminated transfer worker. The same cause
remains available when polling. `remote_write_may_be_partial` is true only when
an upload may have started writing and may have left something behind;
investigate such writes before retrying. `why` names the step that failed and
quotes the target's own reason, shortened to 4096 bytes. Many SFTP servers,
including OpenSSH, report conditions such as a full disk only as `Failure`. Raw
errors from this service's own storage are not returned.
