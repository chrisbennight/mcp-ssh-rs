//! Explicit upload replacement using the OpenSSH POSIX rename extension.

use std::sync::atomic::Ordering;

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use russh_sftp::{
    client::RawSftpSession,
    protocol::{FileAttributes, OpenFlags, Packet, StatusCode},
};
use tokio::io::AsyncReadExt as _;

use super::{
    FileError, Progress, RemotePath, SftpError, binary_stream, failed, said, unavailable,
    unreadable_source, written_elsewhere,
};
use crate::{
    connect::Connection,
    transfer::{Failure, PreparedUpload},
};

pub(super) const WRITE_WINDOW: usize = 8;

// Keep writes local to the upload future so cancellation cannot leave a worker
// issuing more requests. Stop reading on failure and drain outstanding replies
// before the caller removes the temporary file.
pub(super) async fn write_chunks<const WINDOW: usize>(
    raw: &RawSftpSession,
    handle: &str,
    input: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    chunk_bytes: usize,
) -> Result<(), FileError> {
    const {
        assert!(WINDOW > 0 && WINDOW <= WRITE_WINDOW);
    }
    let mut writes = FuturesUnordered::new();
    let mut buffer = vec![0_u8; chunk_bytes];
    let mut offset = 0_u64;
    let mut result = Ok(());
    let mut eof = false;
    while (!eof && result.is_ok()) || !writes.is_empty() {
        tokio::select! {
            biased;
            reply = writes.next(), if !writes.is_empty() => {
                if let Some(Err(source)) = reply {
                    result = Err(failed("Writing the temporary file", &source));
                }
            }
            read = input.read(&mut buffer), if !eof && result.is_ok() && writes.len() < WINDOW => {
                match read {
                    Ok(0) => eof = true,
                    Ok(count) => {
                        let chunk = buffer.get(..count).ok_or(Failure::RemoteIo)?;
                        writes.push(raw.write(handle, offset, chunk.to_vec()));
                        offset = offset.checked_add(count as u64).ok_or(Failure::TooLarge)?;
                    }
                    Err(source) => result = Err(unreadable_source(&source)),
                }
            }
        }
    }
    result
}

/// Linux stops after this many links, so a longer chain is a loop.
const MAX_LINKS: usize = 40;

/// The file a path names once every link is followed.
///
/// A rename replaces a link rather than the file it points to, so the links
/// have to be followed here. They are followed one at a time because targets
/// differ in how they resolve a path whose last part does not exist yet.
async fn end_of_links(raw: &RawSftpSession, path: &RemotePath) -> Result<String, FileError> {
    let resolving = format!("Resolving {:?}", path.as_str());
    let mut at = path.as_str().to_owned();
    for _ in 0..=MAX_LINKS {
        let (directory, name) = at.rsplit_once('/').unwrap_or_default();
        let is_link = match raw.lstat(at.as_str()).await {
            Ok(found) => found.attrs.is_symlink(),
            Err(source) if said(&source, StatusCode::NoSuchFile) => false,
            Err(source) => return Err(failed(&resolving, &source)),
        };
        let answer = if is_link {
            raw.readlink(at.as_str()).await
        } else {
            raw.realpath(if directory.is_empty() { "/" } else { directory })
                .await
        };
        let answer = answer
            .map_err(|source| failed(&resolving, &source))?
            .files
            .into_iter()
            .next()
            .ok_or_else(|| failed(&resolving, &SftpError::UnexpectedPacket))?
            .filename;
        if !is_link {
            return Ok(format!("{}/{name}", answer.trim_end_matches('/')));
        }
        at = if answer.starts_with('/') {
            answer
        } else {
            format!("{directory}/{answer}")
        };
    }
    Err(FileError {
        cause: Failure::RemoteIo,
        detail: format!("{resolving} failed; there are too many levels of symbolic links."),
    })
}

pub(super) async fn upload(
    connection: &Connection,
    path: &RemotePath,
    stage: &RemotePath,
    input: &mut PreparedUpload,
    progress: &Progress,
) -> Result<Option<String>, FileError> {
    let mut raw = RawSftpSession::new(binary_stream(connection).await?);
    let version = raw.init().await.map_err(|source| unavailable(&source))?;
    if !version
        .extensions
        .get("posix-rename@openssh.com")
        .is_some_and(|version| version == "1")
    {
        let _ = raw.close_session();
        return Err(FileError {
            cause: Failure::UnsupportedOperation,
            detail: "Staged replacement needs the posix-rename@openssh.com extension.".to_owned(),
        });
    }
    let mut chunk_bytes = 64_u64 << 10;
    let mut packet_bytes = None;
    let mut write_len = None;
    if version
        .extensions
        .get(russh_sftp::extensions::LIMITS)
        .is_some_and(|version| version == "1")
    {
        let limits = russh_sftp::client::rawsession::Limits::from(
            raw.limits()
                .await
                .map_err(|source| failed("Reading the SFTP limits", &source))?,
        );
        write_len = limits.write_len;
        if let Some(write_len) = write_len {
            chunk_bytes = chunk_bytes.min(write_len);
        }
        packet_bytes = limits.packet_len;
        raw.set_limits(limits);
    }
    let result = async {
        let destination = end_of_links(&raw, path).await?;
        progress.writing.store(true, Ordering::Release);
        let opened = raw
            .open(
                stage.as_str(),
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::EXCLUDE,
                FileAttributes {
                    permissions: Some(0o600),
                    ..FileAttributes::empty()
                },
            )
            .await;
        let handle = match opened {
            Ok(opened) => opened.handle,
            Err(source) => {
                let mut error = failed(
                    &format!("Creating the temporary file {:?}", stage.as_str()),
                    &source,
                );
                if matches!(source, SftpError::Status(_)) {
                    progress.writing.store(false, Ordering::Release);
                    if error.cause == Failure::RemoteIo && raw.lstat(stage.as_str()).await.is_ok() {
                        error.cause = Failure::AlreadyExists;
                    }
                }
                return Err(error);
            }
        };
        let written = async {
            if let Some(packet_bytes) = packet_bytes {
                chunk_bytes = chunk_bytes.min(
                    packet_bytes
                        .saturating_sub(handle.len() as u64)
                        .saturating_sub(25),
                );
            }
            if chunk_bytes == 0 {
                return Err(FileError::new(
                    Failure::UnsupportedOperation,
                    format!(
                        "The target's SFTP limits leave no room for data: write length {:?}, packet length {packet_bytes:?}.",
                        write_len
                    ),
                ));
            }
            write_chunks::<WRITE_WINDOW>(&raw, &handle, input.reader(), chunk_bytes as usize)
                .await?;
            raw.close(handle)
                .await
                .map_err(|source| failed("Closing the temporary file", &source))?;
            #[derive(serde::Serialize)]
            struct Rename<'a> {
                oldpath: &'a str,
                newpath: &'a str,
            }
            let request = russh_sftp::ser::to_bytes(&Rename {
                oldpath: stage.as_str(),
                newpath: &destination,
            })
            .map_err(|source| {
                FileError::new(
                    Failure::RemoteIo,
                    format!("Encoding the rename request failed: {source}."),
                )
            })?;
            // Retained by the supervisor even if this future is interrupted
            // after the request crosses the wire but before its reply arrives.
            progress.replacing.store(true, Ordering::Release);
            let replacing = format!("Renaming {:?} to {destination:?}", stage.as_str());
            let source = match raw
                .extended("posix-rename@openssh.com", request.to_vec())
                .await
            {
                Ok(Packet::Status(status)) if status.status_code == StatusCode::Ok => {
                    return Ok(());
                }
                Ok(Packet::Status(status)) => {
                    progress.replacing.store(false, Ordering::Release);
                    return Err(failed(&replacing, &SftpError::Status(status)));
                }
                Ok(_) => SftpError::UnexpectedPacket,
                Err(source) => source,
            };
            Err(FileError {
                cause: Failure::ReplacementUnknown,
                ..failed(&replacing, &source)
            })
        }
        .await;
        if let Err(error) = written {
            if error.cause == Failure::ReplacementUnknown {
                return Err(error);
            }
            if let Err(source) = raw.remove(stage.as_str()).await {
                tracing::warn!(
                    cause = error.cause.code(),
                    %error,
                    cleanup = %failed("Removing the temporary file", &source),
                    stage = stage.as_str(),
                    "staged upload failed and temporary file cleanup was not confirmed"
                );
                let removing = format!("Removing {:?}", stage.as_str());
                return Err(FileError {
                    cause: Failure::StagingCleanupFailed,
                    detail: format!("{error} {}", failed(&removing, &source).detail),
                });
            }
            // The destination was not replaced and the temporary file is gone.
            progress.writing.store(false, Ordering::Release);
            return Err(error);
        }
        Ok(written_elsewhere(path, &destination))
    }
    .await;
    let _ = raw.close_session();
    result
}
