//! Bounded binary SFTP operations, reachable only through recorded mediation.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::{OpenFlags, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use crate::connect::Connection;
use crate::transfer::{Failure, quoted};

mod download;
mod info;
mod staged;
pub(crate) use info::inspect;
pub use info::{DirectoryEntry, FileInfo, FileKind, InfoOperation, Metadata};

// Enough for the result tag, field names, byte count, quotes, and punctuation.

// Fixed entry keys, the largest u64, punctuation, and the list envelope fit
// below these deliberately rounded charges. Counting an upper bound avoids
// allocating the serialized answer merely to learn that it is too large.

// russh-sftp 2.4 accepts response lengths up to u32::MAX and allocates the
// declared length before reading the body. Nothing a bounded operation needs
// is larger than one answer plus ample protocol overhead, so reject a target's
// larger declaration before the dependency sees it.
const MAX_SFTP_FRAME_BYTES: u32 = (1 << 20) + (64 << 10);

/// Bounded concurrent read requests for one SFTP download.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadWindow(usize);

impl DownloadWindow {
    pub const MAX_REQUESTS: usize = 64;

    pub const fn new(requests: usize) -> Option<Self> {
        if requests > 0 && requests <= Self::MAX_REQUESTS {
            Some(Self(requests))
        } else {
            None
        }
    }

    pub const fn requests(self) -> usize {
        self.0
    }
}

impl Default for DownloadWindow {
    fn default() -> Self {
        Self(download::READ_AHEAD)
    }
}

/// A transparent SFTP stream that validates each inbound frame before exposing
/// its four-byte length header to the protocol decoder.
///
/// Keeping the header private until it is complete matters: once the decoder
/// sees it, it allocates that declared length before asking for the body.
struct BoundedSftpStream<S> {
    inner: S,
    header: [u8; 4],
    header_read: usize,
    header_exposed: usize,
    body_remaining: usize,
    rejected: bool,
}

impl<S> BoundedSftpStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            header: [0; 4],
            header_read: 0,
            header_exposed: 0,
            body_remaining: 0,
            rejected: false,
        }
    }

    fn invalid_frame() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SFTP response exceeds the operation frame limit",
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedSftpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.rejected {
            return Poll::Ready(Err(Self::invalid_frame()));
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if self.header_exposed == self.header.len() && self.body_remaining == 0 {
            self.header_read = 0;
            self.header_exposed = 0;
        }

        while self.header_read < self.header.len() {
            let this = &mut *self;
            let offset = this.header_read;
            let (inner, bytes) = (&mut this.inner, &mut this.header);
            let Some(header_bytes) = bytes.get_mut(offset..) else {
                return Poll::Ready(Err(Self::invalid_frame()));
            };
            let mut header = ReadBuf::new(header_bytes);
            match Pin::new(inner).poll_read(cx, &mut header) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(source)) => return Poll::Ready(Err(source)),
                Poll::Ready(Ok(())) if header.filled().is_empty() => {
                    let kind = if self.header_read == 0 {
                        io::ErrorKind::UnexpectedEof
                    } else {
                        io::ErrorKind::InvalidData
                    };
                    return Poll::Ready(Err(io::Error::new(kind, "incomplete SFTP frame header")));
                }
                Poll::Ready(Ok(())) => {
                    let read = header.filled().len();
                    self.header_read = self.header_read.saturating_add(read);
                }
            }
        }

        if self.header_exposed == 0 {
            let declared = u32::from_be_bytes(self.header);
            if declared > MAX_SFTP_FRAME_BYTES {
                self.rejected = true;
                return Poll::Ready(Err(Self::invalid_frame()));
            }
            self.body_remaining = declared as usize;
        }

        if self.header_exposed < self.header.len() {
            let amount = output
                .remaining()
                .min(self.header.len().saturating_sub(self.header_exposed));
            let end = self.header_exposed.saturating_add(amount);
            let Some(header) = self.header.get(self.header_exposed..end) else {
                self.rejected = true;
                return Poll::Ready(Err(Self::invalid_frame()));
            };
            output.put_slice(header);
            self.header_exposed = end;
            return Poll::Ready(Ok(()));
        }

        let amount = output.remaining().min(self.body_remaining).min(32 << 10);
        let mut bytes = [0_u8; 32 << 10];
        let Some(body_bytes) = bytes.get_mut(..amount) else {
            self.rejected = true;
            return Poll::Ready(Err(Self::invalid_frame()));
        };
        let mut body = ReadBuf::new(body_bytes);
        match Pin::new(&mut self.inner).poll_read(cx, &mut body) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(source)) => Poll::Ready(Err(source)),
            Poll::Ready(Ok(())) if body.filled().is_empty() => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete SFTP frame body",
            ))),
            Poll::Ready(Ok(())) => {
                self.body_remaining = self.body_remaining.saturating_sub(body.filled().len());
                output.put_slice(body.filled());
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedSftpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A path on the target.
///
/// Absolute, and kept exactly as the caller wrote it: the target resolves `..`,
/// `.`, repeated slashes and links. Simplifying the text here could name a
/// different file, because `a/link/../b` depends on where `link` leads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RemotePath(String);

/// Longest path accepted, which is generous against every filesystem's own
/// limit and bounds what arrives from the wire.
const PATH_MAX: usize = 4096;

impl RemotePath {
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if raw.is_empty() {
            return Err(PathError::Empty);
        }
        if raw.len() > PATH_MAX {
            return Err(PathError::TooLong { max: PATH_MAX });
        }
        if !raw.starts_with('/') {
            return Err(PathError::NotAbsolute);
        }
        if raw.contains('\0') {
            return Err(PathError::InteriorNul);
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RemotePath {
    type Error = PathError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("a path cannot be empty")]
    Empty,
    #[error("a path may be at most {max} bytes")]
    TooLong { max: usize },
    #[error("a path must be absolute; the working directory is not something this service defines")]
    NotAbsolute,
    #[error("a path contains a NUL, which cannot cross the wire intact")]
    InteriorNul,
}

async fn binary_stream(
    connection: &Connection,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, FileError> {
    let no_channel = |source: russh::Error| FileError {
        cause: Failure::SftpUnavailable,
        detail: format!(
            "Opening an SFTP channel failed: {}.",
            quoted(&source.to_string())
        ),
    };
    let channel = connection
        .handle()
        .channel_open_session()
        .await
        .map_err(no_channel)?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(no_channel)?;
    Ok(BoundedSftpStream::new(channel.into_stream()))
}

/// The target has the SSH service but would not start SFTP over it.
fn unavailable(source: &SftpError) -> FileError {
    FileError {
        cause: Failure::SftpUnavailable,
        ..failed("Starting SFTP", source)
    }
}

/// Streams remote bytes directly into the caller's reserved storage.
pub(crate) async fn download(
    connection: &Connection,
    path: &RemotePath,
    sink: &dyn crate::transfer::DownloadSink,
    window: DownloadWindow,
) -> Result<crate::action::FileIdentity, FileError> {
    let mut sftp = RawSftpSession::new(binary_stream(connection).await?);
    let version = sftp.init().await.map_err(|source| unavailable(&source))?;
    let mut chunk_bytes = download::CHUNK_BYTES;
    if version
        .extensions
        .get(russh_sftp::extensions::LIMITS)
        .is_some_and(|version| version == "1")
    {
        let limits = russh_sftp::client::rawsession::Limits::from(
            sftp.limits()
                .await
                .map_err(|source| failed("Reading the SFTP limits", &source))?,
        );
        if let Some(read_len) = limits.read_len {
            chunk_bytes = u64::from(chunk_bytes).min(read_len) as u32;
        }
        if let Some(packet_len) = limits.packet_len {
            // Leave room for the frame length, DATA type, request identifier,
            // and byte-string length. A zero payload allowance is refused.
            chunk_bytes = u64::from(chunk_bytes).min(packet_len.saturating_sub(13)) as u32;
        }
        sftp.set_limits(limits);
    }
    let sftp = Arc::new(sftp);
    let result = async {
        let handle = sftp
            .open(
                path.as_str(),
                OpenFlags::READ,
                russh_sftp::protocol::FileAttributes::empty(),
            )
            .await
            .map_err(|source| failed(&format!("Opening {:?}", path.as_str()), &source))?
            .handle;
        let mut reader =
            download::Reader::new(Arc::clone(&sftp), handle, chunk_bytes, window.requests())
                .map_err(|source| {
                    FileError::new(
                        Failure::RemoteIo,
                        format!(
                            "Reading {:?} could not start: {source}; {chunk_bytes} bytes per read, {} reads at once.",
                            path.as_str(),
                            window.requests()
                        ),
                    )
                })?;
        let received = sink.receive(&mut reader).await;
        // The sink only learns that its stream broke. The reader knows why.
        let received = received.map_err(|error| match reader.failure.take() {
            Some(reason) => FileError {
                detail: format!("Reading {:?} failed; {reason}.", path.as_str()),
                cause: error.cause,
            },
            None => error,
        });
        drop(reader);
        // This dedicated session releases its read handle on teardown. Do not
        // wait for another peer acknowledgement after publication succeeded.
        received
    }
    .await;
    let _ = sftp.close_session();
    result
}

/// What an upload may have done to the target so far.
///
/// Kept outside the upload itself, so that it still answers when the upload is
/// cancelled or runs out of time between a request and its reply.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    /// A request that creates or changes a file may have taken effect.
    pub(crate) writing: AtomicBool,
    /// A request to replace the destination may have taken effect.
    pub(crate) replacing: AtomicBool,
}

/// Returns what to tell the caller about where the bytes went, if anything.
pub(crate) async fn upload_with_staging(
    connection: &Connection,
    path: &RemotePath,
    input: &mut crate::transfer::PreparedUpload,
    overwrite: bool,
    stage: Option<&RemotePath>,
    progress: &Progress,
) -> Result<Option<String>, FileError> {
    if let Some(stage) = stage {
        staged::upload(connection, path, stage, input, progress).await
    } else {
        upload(connection, path, input, overwrite, progress).await
    }
}

/// A failed upload may have changed the remote file; callers must never replay it automatically.
async fn upload(
    connection: &Connection,
    path: &RemotePath,
    input: &mut crate::transfer::PreparedUpload,
    overwrite: bool,
    progress: &Progress,
) -> Result<Option<String>, FileError> {
    let sftp = SftpSession::new(binary_stream(connection).await?)
        .await
        .map_err(|source| unavailable(&source))?;
    let result = async {
        let mode = if overwrite {
            OpenFlags::TRUNCATE
        } else {
            OpenFlags::EXCLUDE
        };
        progress.writing.store(true, Ordering::Release);
        let opened = sftp
            .open_with_flags(path.as_str(), OpenFlags::CREATE | OpenFlags::WRITE | mode)
            .await;
        let mut file = match opened {
            Ok(file) => file,
            Err(source) => {
                let mut error = failed(&format!("Opening {:?}", path.as_str()), &source);
                if matches!(source, SftpError::Status(_)) {
                    progress.writing.store(false, Ordering::Release);
                    // The protocol has no status for a file that is already
                    // there, so an unexplained refusal is looked into.
                    if !overwrite
                        && error.cause == Failure::RemoteIo
                        && sftp.symlink_metadata(path.as_str()).await.is_ok()
                    {
                        error.cause = Failure::AlreadyExists;
                    }
                }
                return Err(error);
            }
        };
        let note = match sftp.canonicalize(path.as_str()).await {
            Ok(written) => written_elsewhere(path, &written),
            Err(source) => Some(format!(
                "The path written could not be confirmed. {}",
                failed(&format!("Resolving {:?}", path.as_str()), &source).detail
            )),
        };
        let broke = |source: io::Error| FileError {
            cause: Failure::RemoteIo,
            detail: format!(
                "Writing {:?} failed: {}.",
                path.as_str(),
                quoted(&source.to_string())
            ),
        };
        // Copied here so that a failed read is not reported as a failed write.
        let mut buffer = [0_u8; 8 << 10];
        loop {
            let count = input
                .reader()
                .read(&mut buffer)
                .await
                .map_err(|source| unreadable_source(&source))?;
            if count == 0 {
                break;
            }
            let chunk = buffer.get(..count).ok_or(Failure::RemoteIo)?;
            file.write_all(chunk).await.map_err(broke)?;
        }
        file.shutdown().await.map_err(broke)?;
        Ok(note)
    }
    .await;
    if let Err(error) = sftp.close().await {
        tracing::debug!(%error, "an SFTP session could not be closed");
    }
    result
}

/// The upload's own bytes could not be read, which the target had no part in.
fn unreadable_source(source: &io::Error) -> FileError {
    FileError {
        cause: Failure::RemoteIo,
        detail: format!("This service could not read the uploaded file: {source}."),
    }
}

/// Names the file an upload wrote when the target's path for it differs from
/// the requested one.
fn written_elsewhere(requested: &RemotePath, written: &str) -> Option<String> {
    (written != requested.as_str()).then(|| format!("Wrote to {}", quoted(written)))
}

/// Whether the target answered with a particular status rather than failing
/// some other way.
///
/// The protocol says several things through a status that are not failures —
/// the end of a directory, a name that is not there — and telling them apart
/// from a refusal is the difference between an answer and a wrong answer.
fn said(source: &SftpError, code: StatusCode) -> bool {
    matches!(
        source,
        SftpError::Status(status) if status.status_code == code
    )
}

/// Why the target or the connection to it failed, in its own words.
fn reason(source: &SftpError) -> String {
    match source {
        SftpError::Status(status) if status.error_message.is_empty() => {
            format!(
                "the target said {}",
                quoted(&status.status_code.to_string())
            )
        }
        SftpError::Status(status) => {
            format!("the target said {}", quoted(&status.error_message))
        }
        other => format!("the connection reported {}", quoted(&other.to_string())),
    }
}

/// A step the target did not complete, and the reason it gave.
fn failed(step: &str, source: &SftpError) -> FileError {
    FileError {
        cause: if said(source, StatusCode::NoSuchFile) {
            Failure::NotFound
        } else if said(source, StatusCode::PermissionDenied) {
            Failure::PermissionDenied
        } else {
            Failure::RemoteIo
        },
        detail: format!("{step} failed; {}.", reason(source)),
    }
}

/// A failed file operation: its category, then the step and reason if known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError {
    pub(crate) cause: Failure,
    pub(crate) detail: String,
}

impl FileError {
    #[must_use]
    pub const fn new(cause: Failure, detail: String) -> Self {
        Self { cause, detail }
    }
}

impl From<Failure> for FileError {
    fn from(cause: Failure) -> Self {
        Self {
            cause,
            detail: String::new(),
        }
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.cause.message())?;
        if !self.detail.is_empty() {
            write!(f, " {}", self.detail)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use russh::keys::ssh_key;
    use russh::server::{self, Auth, Msg, Server as _};
    use russh::{Channel, ChannelId, keys};
    use russh_sftp::protocol::{
        Attrs, Data, File, FileAttributes, Handle, Name, Status, StatusCode, Version,
    };
    use tokio::net::TcpListener;

    use super::*;
    use crate::connect::{Connector, CredentialError, CredentialSource, Timeouts};
    use crate::registry::{CredentialRef, PinnedHostKey, Registry};
    use crate::secret::Secret;
    use crate::{HostId, RoleId};

    /// A target that serves a real directory over the real protocol.
    ///
    /// The point of using `russh-sftp`'s own server rather than a stub is that
    /// both ends then encode and decode actual SFTP packets. A fake that
    /// returned what this module expected would agree with this module's
    /// reading of the protocol and establish nothing about it.
    #[derive(Clone)]
    struct FileServer {
        root: PathBuf,
        answer_close: bool,
        rename_supported: bool,
        rename_wait: Option<Arc<tokio::sync::Notify>>,
        /// Channels kept until their subsystem request arrives, because the
        /// SFTP server takes the channel itself rather than a channel id.
        channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    }

    impl server::Server for FileServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for FileServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.channels.lock().await.insert(channel.id(), channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            if name != "sftp" {
                let _ = session.channel_failure(channel);
                return Ok(());
            }
            let _ = session.channel_success(channel);
            let taken = self.channels.lock().await.remove(&channel).unwrap();
            russh_sftp::server::run(
                taken.into_stream(),
                Files {
                    root: self.root.clone(),
                    open: HashMap::new(),
                    answer_close: self.answer_close,
                    rename_supported: self.rename_supported,
                    rename_wait: self.rename_wait.clone(),
                    listed: std::collections::HashSet::new(),
                },
            )
            .await;
            Ok(())
        }
    }

    /// The directory the target is serving.
    ///
    /// Backed by a real temporary directory rather than a map in memory, so a
    /// read that says a file is 900 bytes is answering from the same place the
    /// bytes come from.
    struct Files {
        root: PathBuf,
        open: HashMap<String, PathBuf>,
        listed: std::collections::HashSet<String>,
        answer_close: bool,
        rename_supported: bool,
        rename_wait: Option<Arc<tokio::sync::Notify>>,
    }

    impl Files {
        /// Resolves a client path inside the served directory.
        fn resolve(&self, path: &str) -> PathBuf {
            self.root.join(path.trim_start_matches('/'))
        }

        fn attributes(path: &Path) -> Option<FileAttributes> {
            let meta = std::fs::metadata(path).ok()?;
            let mut attrs = FileAttributes {
                size: Some(meta.len()),
                ..FileAttributes::default()
            };
            attrs.set_dir(meta.is_dir());
            attrs.set_regular(meta.is_file());
            Some(attrs)
        }

        /// Describes a link itself rather than what it points to.
        fn link_attributes(path: &Path) -> Option<FileAttributes> {
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.is_symlink() {
                return Self::attributes(path);
            }
            let mut attrs = FileAttributes {
                size: Some(meta.len()),
                ..FileAttributes::default()
            };
            attrs.set_symlink(true);
            Some(attrs)
        }
    }

    impl russh_sftp::server::Handler for Files {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            let mut version = Version::new();
            if self.rename_supported {
                version
                    .extensions
                    .insert("posix-rename@openssh.com".to_owned(), "1".to_owned());
            }
            Ok(version)
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: russh_sftp::protocol::OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Handle, Self::Error> {
            let path = self.resolve(&filename);
            let exists = path.exists();
            if path.is_symlink() && pflags.contains(OpenFlags::EXCLUDE) {
                return Err(StatusCode::Failure);
            }
            if exists && pflags.contains(OpenFlags::EXCLUDE) {
                return Err(StatusCode::Failure);
            }
            if !exists && !pflags.contains(OpenFlags::CREATE) {
                return Err(StatusCode::NoSuchFile);
            }
            // CREATE makes a file that is not there; TRUNCATE is what empties
            // one that is. Conflating them would let a client that asked only
            // to create still pass a test about replacing what was there.
            if !exists || pflags.contains(OpenFlags::TRUNCATE) {
                std::fs::write(&path, b"").map_err(|_| StatusCode::Failure)?;
            }
            let handle = format!("f{id}");
            self.open.insert(handle.clone(), path);
            Ok(Handle { id, handle })
        }

        async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
            if !self.answer_close {
                return std::future::pending().await;
            }
            self.open.remove(&handle);
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: "en-US".to_owned(),
            })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            let path = self.open.get(&handle).ok_or(StatusCode::Failure)?;
            use std::os::unix::fs::FileExt as _;
            let file = std::fs::File::open(path).map_err(|_| StatusCode::Failure)?;
            let mut bytes = vec![0; len as usize];
            let count = file
                .read_at(&mut bytes, offset)
                .map_err(|_| StatusCode::Failure)?;
            if count == 0 {
                return Err(StatusCode::Eof);
            }
            bytes.truncate(count);
            Ok(Data { id, data: bytes })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<Status, Self::Error> {
            let path = self.open.get(&handle).ok_or(StatusCode::Failure)?;
            if path.ends_with("full") {
                return Ok(Status {
                    id,
                    status_code: StatusCode::Failure,
                    error_message: "No space left on device".to_owned(),
                    language_tag: String::new(),
                });
            }
            use std::os::unix::fs::FileExt as _;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(|_| StatusCode::Failure)?;
            file.write_all_at(&data, offset)
                .map_err(|_| StatusCode::Failure)?;
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: "en-US".to_owned(),
            })
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
            let path = self.resolve(&path);
            if !path.is_dir() {
                return Err(StatusCode::NoSuchFile);
            }
            let handle = format!("d{id}");
            self.open.insert(handle.clone(), path);
            Ok(Handle { id, handle })
        }

        async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
            if !self.listed.insert(handle.clone()) {
                return Err(StatusCode::Eof);
            }
            let path = self.open.get(&handle).ok_or(StatusCode::Failure)?;
            let mut paths: Vec<_> = std::fs::read_dir(path)
                .map_err(|_| StatusCode::Failure)?
                .collect::<Result<_, _>>()
                .map_err(|_| StatusCode::Failure)?;
            paths.sort_by_key(|entry| entry.file_name());
            let files = paths
                .into_iter()
                .map(|entry| File {
                    filename: entry.file_name().to_string_lossy().into_owned(),
                    longname: String::new(),
                    attrs: Files::link_attributes(&entry.path()).unwrap(),
                })
                .collect();
            Ok(Name { id, files })
        }

        async fn remove(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
            std::fs::remove_file(self.resolve(&path)).map_err(|_| StatusCode::Failure)?;
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: String::new(),
            })
        }

        async fn extended(
            &mut self,
            id: u32,
            request: String,
            data: Vec<u8>,
        ) -> Result<russh_sftp::protocol::Packet, Self::Error> {
            if request != "posix-rename@openssh.com" || !self.rename_supported {
                return Err(StatusCode::OpUnsupported);
            }
            #[derive(serde::Deserialize)]
            struct Rename {
                oldpath: String,
                newpath: String,
            }
            let paths: Rename =
                russh_sftp::de::from_bytes(&mut data.into()).map_err(|_| StatusCode::BadMessage)?;
            std::fs::rename(self.resolve(&paths.oldpath), self.resolve(&paths.newpath))
                .map_err(|_| StatusCode::Failure)?;
            if let Some(ready) = &self.rename_wait {
                ready.notify_one();
                std::future::pending::<()>().await;
            }
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: String::new(),
            }
            .into())
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let resolved = self.resolve(&path);
            Ok(Attrs {
                id,
                attrs: Files::attributes(&resolved).ok_or(StatusCode::NoSuchFile)?,
            })
        }

        /// Unlike `stat`, this does not follow a link: it describes the link.
        /// That distinction is the whole content of the question the client
        /// asks with it, so answering it with `stat` would answer nothing.
        async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let attrs =
                Files::link_attributes(&self.resolve(&path)).ok_or(StatusCode::NoSuchFile)?;
            Ok(Attrs { id, attrs })
        }

        async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
            let to = std::fs::read_link(self.resolve(&path)).map_err(|_| StatusCode::NoSuchFile)?;
            Ok(Name {
                id,
                files: vec![File::dummy(to.to_string_lossy().into_owned())],
            })
        }

        async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
            let path = self.open.get(&handle).ok_or(StatusCode::Failure)?.clone();
            Ok(Attrs {
                id,
                attrs: Files::attributes(&path).ok_or(StatusCode::NoSuchFile)?,
            })
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
            // Some targets resolve a path whose last part is missing and some
            // refuse to. This one refuses, which is the harder case.
            let resolved = self
                .resolve(&path)
                .canonicalize()
                .map_err(|_| StatusCode::NoSuchFile)?;
            let root = self.root.canonicalize().map_err(|_| StatusCode::Failure)?;
            let inside = resolved
                .strip_prefix(root)
                .map_err(|_| StatusCode::Failure)?;
            Ok(Name {
                id,
                files: vec![File::dummy(format!("/{}", inside.display()))],
            })
        }
    }

    struct OneKey(String);

    impl CredentialSource for OneKey {
        async fn fetch(&self, _: &CredentialRef) -> Result<Secret<String>, CredentialError> {
            Ok(Secret::new(self.0.clone()))
        }
    }

    /// A connection to a target serving a temporary directory.
    async fn served(root: &Path) -> Connection {
        served_with_close(root, true).await
    }

    async fn served_with_close(root: &Path, answer_close: bool) -> Connection {
        served_with_options(root, answer_close, true).await
    }

    async fn served_with_options(
        root: &Path,
        answer_close: bool,
        rename_supported: bool,
    ) -> Connection {
        served_with_rename_wait(root, answer_close, rename_supported, None).await
    }

    async fn served_with_rename_wait(
        root: &Path,
        answer_close: bool,
        rename_supported: bool,
        rename_wait: Option<Arc<tokio::sync::Notify>>,
    ) -> Connection {
        let host_key =
            keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519).unwrap();
        let pinned =
            PinnedHostKey::parse(&host_key.public_key().to_openssh().unwrap().to_string()).unwrap();
        let config = Arc::new(server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(1),
            keys: vec![host_key],
            ..server::Config::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mut target_server = FileServer {
            root: root.to_path_buf(),
            answer_close,
            rename_supported,
            rename_wait,
            channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        tokio::spawn(async move {
            let _ = target_server.run_on_socket(config, &listener).await;
        });

        let client_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        let connector = Connector::new(OneKey(client_key), Timeouts::default());
        // Resolved from a registry, as production does: a target names the host
        // and role it was looked up for, and only a lookup can make one.
        let registry = Registry::from_json(&format!(
            r#"{{"testhost": {{"address": "{address}", "host_key": "{key}",
                 "roles": {{"readonly": {{"user": "agent",
                            "access_class": "read_only", "credential": "mcp-ssh/test/readonly"}}}}}}}}"#,
            address = address,
            key = pinned.as_str(),
        ))
        .unwrap();
        let target = registry
            .resolve(
                &HostId::parse("testhost").unwrap(),
                &RoleId::parse("readonly").unwrap(),
            )
            .unwrap();
        connector.connect(&target).await.unwrap()
    }

    /// A directory that goes away with the test.
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-ssh-files-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn bounded_metadata_listing_and_checksums_use_sftp_without_publishing_contents() {
        let root = scratch();
        let content = b"binary\0data";
        std::fs::write(root.join("binary"), content).unwrap();
        std::fs::create_dir(root.join("many")).unwrap();
        for index in 0..140 {
            std::fs::write(root.join("many").join(format!("entry-{index:03}")), []).unwrap();
        }
        std::os::unix::fs::symlink("../binary", root.join("many/a-link")).unwrap();
        std::os::unix::fs::symlink("many", root.join("link-directory")).unwrap();
        let connection = served(&root).await;
        let observed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stat = inspect(
            &connection,
            &path("/binary"),
            InfoOperation::Stat,
            1 << 20,
            DownloadWindow::default(),
            observed.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(
            stat,
            FileInfo::Stat {
                metadata: Metadata {
                    bytes: Some(11),
                    kind: FileKind::File,
                    ..
                }
            }
        ));
        let listing = inspect(
            &connection,
            &path("/link-directory"),
            InfoOperation::List,
            1 << 20,
            DownloadWindow::default(),
            observed.clone(),
        )
        .await
        .unwrap();
        let FileInfo::List { entries, truncated } = listing else {
            panic!("directory result");
        };
        assert_eq!(entries.len(), 141);
        assert!(!truncated);
        let kinds: Vec<_> = entries.iter().map(|entry| entry.metadata.kind).collect();
        assert!(kinds.starts_with(&[FileKind::Symlink, FileKind::File]));
        let FileInfo::List { entries, truncated } = inspect(
            &connection,
            &path("/many"),
            InfoOperation::List,
            1000,
            DownloadWindow::default(),
            observed.clone(),
        )
        .await
        .unwrap() else {
            panic!("directory result");
        };
        assert!(!entries.is_empty() && entries.len() < 141);
        assert!(truncated, "the output limit cut the listing silently");
        let checksum = inspect(
            &connection,
            &path("/binary"),
            InfoOperation::Checksum,
            1 << 20,
            DownloadWindow::default(),
            observed.clone(),
        )
        .await
        .unwrap();
        let expected = crate::transfer::identity(String::new(), content);
        assert_eq!(
            checksum,
            FileInfo::Checksum {
                bytes: 11,
                sha256: expected.sha256.clone()
            }
        );
        assert_eq!(observed.load(std::sync::atomic::Ordering::Relaxed), 11);
        let through_link = inspect(
            &connection,
            &path("/many/a-link"),
            InfoOperation::Stat,
            1 << 20,
            DownloadWindow::default(),
            observed.clone(),
        )
        .await
        .unwrap();
        assert_eq!(through_link, stat);
        assert_eq!(
            download(
                &connection,
                &path("/many/a-link"),
                &HashSink,
                DownloadWindow::default()
            )
            .await
            .unwrap(),
            expected
        );
        // Opening a directory works, so only the read can say what went wrong.
        let refused = inspect(
            &connection,
            &path("/many"),
            InfoOperation::Checksum,
            1 << 20,
            DownloadWindow::default(),
            observed,
        )
        .await
        .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains(r#"Reading "/many" failed; the target said "Failure"."#),
            "{refused}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A record keeps less of a listing than its caller is given, says so, and
    /// stays readable by the history reader.
    #[test]
    fn a_recorded_listing_is_shortened_and_marked() {
        let listing = FileInfo::List {
            entries: vec![
                DirectoryEntry {
                    name: Some("entry".to_owned()),
                    metadata: FileAttributes::default().into(),
                };
                5000
            ],
            truncated: false,
        };
        assert!(!listing.is_bounded());
        let recorded = listing.recorded();
        assert!(recorded.is_bounded());
        let FileInfo::List { entries, truncated } = recorded else {
            panic!("directory result");
        };
        assert!(truncated && !entries.is_empty());
    }

    /// Versions that refused links recorded this cause, and their records must
    /// stay readable.
    #[test]
    fn a_recorded_link_refusal_still_parses() {
        let state = r#"{"state":"transfer_failed","cause":"symbolic_link","remote_write_may_be_partial":true}"#;
        assert!(serde_json::from_str::<crate::run::RunState>(state).is_ok());
    }

    #[tokio::test]
    async fn uploads_write_through_links_and_name_the_file_written() {
        use std::os::unix::fs::symlink;
        let root = scratch();
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("real/file"), b"old").unwrap();
        symlink("real/file", root.join("link")).unwrap();
        symlink("real/new", root.join("dangling")).unwrap();
        symlink("real/staged", root.join("dangling-staged")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        let connection = served(&root).await;
        let place = async |remote: &str, overwrite: bool, stage: Option<&str>| {
            let progress = Progress::default();
            let mut input =
                crate::transfer::PreparedUpload::new(String::new(), b"new".to_vec()).unwrap();
            let stage = stage.map(path);
            let result = upload_with_staging(
                &connection,
                &path(remote),
                &mut input,
                overwrite,
                stage.as_ref(),
                &progress,
            )
            .await;
            (result, progress.writing.load(Ordering::Acquire))
        };

        // An existing link is an existing file, wherever it points.
        for link in ["/link", "/dangling"] {
            let (refused, may_be_partial) = place(link, false, None).await;
            assert_eq!(refused.unwrap_err().cause, Failure::AlreadyExists);
            assert!(!may_be_partial);
        }
        for (link, stage, real) in [
            ("/link", None, "/real/file"),
            ("/link", Some("/stage"), "/real/file"),
            ("/dangling", None, "/real/new"),
            ("/dangling-staged", Some("/stage"), "/real/staged"),
        ] {
            let real_file = root.join(real.trim_start_matches('/'));
            if real_file.exists() {
                std::fs::write(&real_file, b"old").unwrap();
            }
            let note = place(link, true, stage).await.0.unwrap();
            assert_eq!(std::fs::read(&real_file).unwrap(), b"new");
            assert!(root.join(link.trim_start_matches('/')).is_symlink());
            assert_eq!(note, Some(format!("Wrote to {real:?}")));
        }
        assert_eq!(place("/real/file", true, None).await.0.unwrap(), None);

        for stage in [None, Some("/stage")] {
            let (refused, may_be_partial) = place("/loop", true, stage).await;
            assert!(refused.is_err());
            assert!(!may_be_partial);
        }
        assert!(!root.join("stage").exists());

        let (refused, may_be_partial) = place("/real/full", true, None).await;
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("No space left on device")
        );
        assert!(may_be_partial);

        // A failure to read the service's own copy is not blamed on the target.
        struct Broken;
        impl AsyncRead for Broken {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::other("private storage")))
            }
        }
        let identity = crate::transfer::identity(String::new(), b"new");
        let mut input = crate::transfer::PreparedUpload::from_reader(identity, Box::new(Broken));
        let error = upload(
            &connection,
            &path("/real/file"),
            &mut input,
            true,
            &Progress::default(),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("private storage"),
            "the reason is missing: {error}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn staged_replacement_requires_peer_support_and_preserves_existing_temporary_files() {
        use crate::transfer::{Failure, PreparedUpload};
        let root = scratch();
        std::fs::write(root.join("destination"), b"old").unwrap();
        let supported = served(&root).await;
        let unsupported = served_with_options(&root, true, false).await;
        let input =
            || PreparedUpload::new("file://fixture".to_owned(), b"replacement\0".to_vec()).unwrap();
        assert_eq!(
            upload_with_staging(
                &unsupported,
                &path("/destination"),
                &mut input(),
                true,
                Some(&path("/temporary")),
                &Progress::default(),
            )
            .await
            .unwrap_err()
            .cause,
            Failure::UnsupportedOperation
        );
        assert!(!root.join("temporary").exists());
        assert_eq!(std::fs::read(root.join("destination")).unwrap(), b"old");
        std::fs::write(root.join("temporary"), b"someone else's file").unwrap();
        assert_eq!(
            upload_with_staging(
                &supported,
                &path("/destination"),
                &mut input(),
                true,
                Some(&path("/temporary")),
                &Progress::default(),
            )
            .await
            .unwrap_err()
            .cause,
            Failure::AlreadyExists
        );
        assert_eq!(
            std::fs::read(root.join("temporary")).unwrap(),
            b"someone else's file"
        );
        assert_eq!(std::fs::read(root.join("destination")).unwrap(), b"old");
        std::fs::remove_file(root.join("temporary")).unwrap();
        upload_with_staging(
            &supported,
            &path("/destination"),
            &mut input(),
            true,
            Some(&path("/temporary")),
            &Progress::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(root.join("destination")).unwrap(),
            b"replacement\0"
        );
        assert!(!root.join("temporary").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn interrupted_rename_preserves_unknown_outcome_and_local_cancellation() {
        use crate::audit::Ledger;
        use crate::clock::TestClock;
        use crate::policy::{Engine, ReviewMode};
        use crate::run::{Cancellation, Limits, Outcome, RunState, Runs, Settled};
        use crate::session::{Lifetime, Purpose, SessionStore};
        use crate::transfer::{Failure, Payload, PreparedUpload};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Observed(std::sync::Mutex<Vec<Outcome>>);
        impl Settled for Observed {
            fn settled(&self, outcome: Outcome) {
                self.0.lock().unwrap().push(outcome);
            }
        }
        let root = scratch();
        let ready = Arc::new(tokio::sync::Notify::new());
        let connection =
            Arc::new(served_with_rename_wait(&root, true, true, Some(Arc::clone(&ready))).await);
        let session = SessionStore::new(
            TestClock::at(1000),
            Lifetime {
                idle: 10000,
                max: 60000,
                grace: 5000,
            },
            1,
        )
        .open(
            crate::PrincipalId::parse("alice").unwrap(),
            HostId::parse("testhost").unwrap(),
            RoleId::parse("readonly").unwrap(),
            Purpose::parse("verify replacement interruption").unwrap(),
            crate::AccessClass::ReadOnly,
        )
        .unwrap();
        let ledger = Ledger::new(TestClock::at(1000));
        let observed = Arc::new(Observed(std::sync::Mutex::new(Vec::new())));
        let runs = Runs::watched(
            Limits {
                wait: Duration::ZERO,
                transfer_timeout: Duration::from_secs(2),
                ..Limits::default()
            },
            Some(observed.clone()),
        );
        for cancel in [true, false] {
            std::fs::write(root.join("destination"), b"old").unwrap();
            let released = Arc::new(AtomicUsize::new(0));
            let input = PreparedUpload::new("file://fixture".to_owned(), b"new".to_vec())
                .unwrap()
                .released_on_success({
                    let released = Arc::clone(&released);
                    move || {
                        released.fetch_add(1, Ordering::SeqCst);
                    }
                });
            let action = crate::action::Action::upload_with_staging(
                path("/destination"),
                input.identity().clone(),
                true,
                Some(path("/temporary")),
            )
            .unwrap();
            let receipt = ledger
                .record_intent(
                    Engine::new(ReviewMode::Disabled).decide_action(&session, action),
                    crate::command::CommandIntent::parse("verify replacement interruption")
                        .unwrap(),
                )
                .unwrap()
                .into_parts()
                .1
                .unwrap();
            let initial = runs
                .transfer(connection.clone(), receipt, Payload::Upload(input))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), ready.notified())
                .await
                .unwrap();
            assert_eq!(std::fs::read(root.join("destination")).unwrap(), b"new");
            if cancel {
                runs.cancel(initial.run()).unwrap();
            }
            let outcome = runs
                .wait(initial.run(), Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(
                outcome.state(),
                RunState::TransferFailed {
                    cause: Failure::ReplacementUnknown,
                    remote_write_may_be_partial: true,
                }
            );
            assert_eq!(
                runs.progress(outcome.run()).unwrap().cancellation,
                if cancel {
                    Cancellation::TransferStopped
                } else {
                    Cancellation::NotRequested
                }
            );
            assert_eq!(released.load(Ordering::SeqCst), 0);
            tokio::time::timeout(Duration::from_secs(1), async {
                while !runs.unfinished().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                observed.0.lock().unwrap().last().unwrap().state(),
                outcome.state()
            );
            assert!(runs.forget(outcome.run()));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn transfer_failures_preserve_remote_and_publication_causes() {
        use crate::audit::Ledger;
        use crate::clock::TestClock;
        use crate::policy::{Engine, ReviewMode};
        use crate::run::{Limits, RunState, Runs};
        use crate::session::{Lifetime, Purpose, SessionStore};
        use crate::transfer::{DownloadSink, Failure, Payload};

        struct Unavailable {
            panics: bool,
            cancel: bool,
            ready: Arc<tokio::sync::Notify>,
        }
        impl DownloadSink for Unavailable {
            fn receive<'a>(
                &'a self,
                reader: &'a mut (dyn AsyncRead + Unpin + Send),
            ) -> crate::transfer::TransferFuture<'a> {
                Box::pin(async move {
                    assert!(!self.panics, "synthetic transfer worker failure");
                    let size = tokio::io::copy(&mut reader.take(9), &mut tokio::io::sink())
                        .await
                        .unwrap();
                    if self.cancel {
                        self.ready.notify_one();
                        return std::future::pending().await;
                    }
                    Err(if size > 8 {
                        Failure::TooLarge
                    } else {
                        Failure::PublicationUnavailable
                    }
                    .into())
                })
            }
        }
        let root = scratch();
        std::fs::write(root.join("present"), b"bytes").unwrap();
        let large = std::fs::File::create(root.join("large")).unwrap();
        large.set_len(9).unwrap();
        let connection = Arc::new(served(&root).await);
        let session = SessionStore::new(
            TestClock::at(1000),
            Lifetime {
                idle: 10000,
                max: 60000,
                grace: 5000,
            },
            1,
        )
        .open(
            crate::PrincipalId::parse("alice").unwrap(),
            HostId::parse("testhost").unwrap(),
            RoleId::parse("readonly").unwrap(),
            Purpose::parse("verify file failures").unwrap(),
            crate::AccessClass::ReadOnly,
        )
        .unwrap();
        let ledger = Ledger::new(TestClock::at(1000));
        struct Observed(std::sync::Mutex<Vec<crate::run::Outcome>>);
        impl crate::run::Settled for Observed {
            fn settled(&self, outcome: crate::run::Outcome) {
                self.0.lock().unwrap().push(outcome);
            }
        }
        let observed = Arc::new(Observed(std::sync::Mutex::new(Vec::new())));
        let runs = Runs::watched(
            Limits {
                wait: Duration::from_millis(20),
                ..Limits::default()
            },
            Some(observed.clone()),
        );
        for (remote, cause, panics) in [
            ("/missing", Failure::NotFound, false),
            ("/large", Failure::TooLarge, false),
            ("/present", Failure::PublicationUnavailable, false),
            ("/present", Failure::WorkerStopped, true),
            ("/present", Failure::Cancelled, false),
        ] {
            let action = crate::action::Action::download(path(remote)).unwrap();
            let decision = Engine::new(ReviewMode::Disabled).decide_action(&session, action);
            let receipt = ledger
                .record_intent(
                    decision,
                    crate::command::CommandIntent::parse("verify file failures").unwrap(),
                )
                .unwrap()
                .into_parts()
                .1
                .unwrap();
            let ready = Arc::new(tokio::sync::Notify::new());
            let mut outcome = runs
                .transfer(
                    connection.clone(),
                    receipt,
                    Payload::Download(Arc::new(Unavailable {
                        panics,
                        cancel: cause == Failure::Cancelled,
                        ready: Arc::clone(&ready),
                    })),
                )
                .await
                .unwrap();
            if cause == Failure::Cancelled {
                tokio::time::timeout(Duration::from_secs(3), ready.notified())
                    .await
                    .unwrap();
                assert!(outcome.still_running());
                runs.cancel(outcome.run()).unwrap();
            }
            if outcome.still_running() {
                outcome = runs
                    .wait(outcome.run(), Duration::from_secs(10))
                    .await
                    .unwrap();
            }
            assert_eq!(
                outcome.state(),
                RunState::TransferFailed {
                    cause,
                    remote_write_may_be_partial: false
                }
            );
            if cause == Failure::Cancelled {
                let progress = runs.progress(outcome.run()).unwrap();
                assert_eq!(
                    progress.cancellation,
                    crate::run::Cancellation::TransferStopped
                );
                assert_eq!(progress.transfer_bytes_read, 5);
            }
            assert!(outcome.file().is_none());
            let later = runs.wait(outcome.run(), Duration::ZERO).await.unwrap();
            assert_eq!(later.state(), outcome.state());
            tokio::time::timeout(Duration::from_secs(1), async {
                while !runs.unfinished().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                observed.0.lock().unwrap().last().unwrap().state(),
                outcome.state()
            );
            assert!(runs.forget(outcome.run()));
        }
        assert_eq!(observed.0.lock().unwrap().len(), 5);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_checksum_is_limited_by_the_transfer_timeout_and_not_by_size() {
        use crate::clock::TestClock;
        use crate::run::{Limits, RunState, Runs};
        let bytes = (64 << 20) + 1;
        let root = scratch();
        std::fs::File::create(root.join("large"))
            .unwrap()
            .set_len(bytes)
            .unwrap();
        let connection = Arc::new(served(&root).await);
        let session = crate::session::SessionStore::new(
            TestClock::at(1000),
            crate::session::Lifetime {
                idle: 10000,
                max: 60000,
                grace: 5000,
            },
            1,
        )
        .open(
            crate::PrincipalId::parse("alice").unwrap(),
            HostId::parse("testhost").unwrap(),
            RoleId::parse("readonly").unwrap(),
            crate::session::Purpose::parse("checksum a large file").unwrap(),
            crate::AccessClass::ReadOnly,
        )
        .unwrap();
        let ledger = crate::audit::Ledger::new(TestClock::at(1000));
        for timeout in [Limits::default().transfer_timeout, Duration::from_millis(1)] {
            let action =
                crate::action::Action::file_info(path("/large"), InfoOperation::Checksum).unwrap();
            let decision = crate::policy::Engine::new(crate::policy::ReviewMode::Disabled)
                .decide_action(&session, action);
            let intent = crate::command::CommandIntent::parse("checksum a large file").unwrap();
            let receipt = ledger.record_intent(decision, intent).unwrap();
            let outcome = Runs::new(Limits {
                transfer_timeout: timeout,
                wait: Duration::from_secs(120),
                ..Limits::default()
            })
            .transfer(
                connection.clone(),
                receipt.into_parts().1.unwrap(),
                crate::transfer::Payload::FileInfo,
            )
            .await
            .unwrap();
            if timeout == Limits::default().transfer_timeout {
                assert!(
                    matches!(outcome.info(), Some(FileInfo::Checksum { bytes: read, .. }) if *read == bytes),
                    "{:?}",
                    outcome.state()
                );
            } else {
                assert_eq!(
                    outcome.state(),
                    RunState::TransferFailed {
                        cause: Failure::TimedOut,
                        remote_write_may_be_partial: false
                    }
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// An upload source is released only by a write that reached the target,
    /// and by the transfer itself: a caller that stopped waiting does not keep
    /// it held. A failed write keeps the source for an investigated retry.
    /// A released source is not offered back to the caller as a file the run
    /// produced, but the record still names it as the input that was placed.
    ///
    /// The release also follows the reported outcome. A release still running
    /// when the deadline passes must not leave a success reported as a
    /// timeout, which promises the source is still there for a retry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_a_successful_upload_releases_its_source() {
        use crate::audit::Ledger;
        use crate::clock::TestClock;
        use crate::policy::{Engine, ReviewMode};
        use crate::run::{Limits, RunState, Runs};
        use crate::session::{Lifetime, Purpose, SessionStore};
        use crate::transfer::{Payload, PreparedUpload};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt as _;

        let root = scratch();
        let connection = Arc::new(served(&root).await);
        let session = SessionStore::new(
            TestClock::at(1000),
            Lifetime {
                idle: 10000,
                max: 60000,
                grace: 5000,
            },
            1,
        )
        .open(
            crate::PrincipalId::parse("alice").unwrap(),
            HostId::parse("testhost").unwrap(),
            RoleId::parse("readonly").unwrap(),
            Purpose::parse("verify upload release").unwrap(),
            crate::AccessClass::ReadOnly,
        )
        .unwrap();
        let ledger = Ledger::new(TestClock::at(1000));
        // No wait at all, so the call hands back a transfer that is still going.
        let deadline = Duration::from_secs(1);
        let runs = Runs::new(Limits {
            wait: Duration::ZERO,
            transfer_timeout: deadline,
            ..Limits::default()
        });
        let bytes = b"placed bytes";
        for (remote, succeeds, releasing) in [
            ("/placed", true, Duration::ZERO),
            ("/missing/placed", false, Duration::ZERO),
            ("/slowly-released", true, deadline.saturating_mul(2)),
        ] {
            let released = Arc::new(AtomicUsize::new(0));
            // The test supplies the bytes, so the transfer cannot finish first.
            let (mut sender, reader) = tokio::io::duplex(64);
            let input = PreparedUpload::from_reader(
                crate::transfer::identity("mcp-file://test/source".to_owned(), bytes),
                Box::new(reader),
            )
            .released_on_success({
                let released = Arc::clone(&released);
                move || {
                    // Blocks without stalling the runtime, so the deadline
                    // can pass while the release is still running.
                    tokio::task::block_in_place(|| std::thread::sleep(releasing));
                    released.fetch_add(1, Ordering::SeqCst);
                }
            });
            let source = input.identity().clone();
            let action =
                crate::action::Action::upload(path(remote), source.clone(), false).unwrap();
            let decision = Engine::new(ReviewMode::Disabled).decide_action(&session, action);
            let receipt = ledger
                .record_intent(
                    decision,
                    crate::command::CommandIntent::parse("verify upload release").unwrap(),
                )
                .unwrap()
                .into_parts()
                .1
                .unwrap();
            let outcome = runs
                .transfer(connection.clone(), receipt, Payload::Upload(input))
                .await
                .unwrap();
            if succeeds {
                assert!(outcome.still_running());
                assert_eq!(released.load(Ordering::SeqCst), 0);
                sender.write_all(bytes).await.unwrap();
            }
            drop(sender);
            let mut outcome = runs
                .wait(outcome.run(), Duration::from_secs(10))
                .await
                .unwrap();
            if succeeds {
                assert_eq!(outcome.state(), RunState::Exited { code: 0 });
                // The released source must not come back as the run's file:
                // a caller offered it would be refused when fetching it.
                assert!(outcome.file().is_none());
                // The record still names the input that was placed.
                let accounted = ledger.record_outcome(outcome).unwrap();
                let crate::audit::Event::Completed { file, .. } = &accounted.entry.event else {
                    panic!("recording an outcome appends its completion");
                };
                assert_eq!(file.as_ref(), Some(&source));
                outcome = accounted.outcome;
            } else {
                assert!(matches!(
                    outcome.state(),
                    RunState::TransferFailed {
                        remote_write_may_be_partial: false,
                        ..
                    }
                ));
                assert!(!outcome.stderr().text.contains("partial"));
            }
            assert_eq!(released.load(Ordering::SeqCst), usize::from(succeeds));
            assert!(runs.forget(outcome.run()));
        }
        assert_eq!(std::fs::read(root.join("placed")).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_published_download_does_not_wait_for_a_read_handle_close_reply() {
        let root = scratch();
        let bytes = [0_u8, 255, b'a'].repeat(1024);
        std::fs::write(root.join("binary"), &bytes).unwrap();
        let connection = served_with_close(&root, false).await;
        let received = tokio::time::timeout(
            Duration::from_secs(2),
            download(
                &connection,
                &path("/binary"),
                &HashSink,
                DownloadWindow::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, crate::transfer::identity(String::new(), &bytes));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn binary_transfer_preserves_bytes_and_requires_explicit_replacement() {
        let root = scratch();
        let connection = served(&root).await;
        let remote = path("/binary");
        let bytes = [0_u8, 255, 254, 128, 10].repeat(3_500_000);
        upload(
            &connection,
            &remote,
            &mut crate::transfer::PreparedUpload::new(String::new(), bytes.clone()).unwrap(),
            false,
            &Progress::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            download(&connection, &remote, &HashSink, DownloadWindow::default())
                .await
                .unwrap(),
            crate::transfer::identity(String::new(), &bytes)
        );
        assert!(
            upload(
                &connection,
                &remote,
                &mut crate::transfer::PreparedUpload::new(String::new(), b"replacement".to_vec())
                    .unwrap(),
                false,
                &Progress::default(),
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(root.join("binary")).unwrap(), bytes);
        upload(
            &connection,
            &remote,
            &mut crate::transfer::PreparedUpload::new(String::new(), b"replacement".to_vec())
                .unwrap(),
            true,
            &Progress::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            download(&connection, &remote, &HashSink, DownloadWindow::default())
                .await
                .unwrap(),
            crate::transfer::identity(String::new(), b"replacement")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    struct HashSink;
    impl crate::transfer::DownloadSink for HashSink {
        fn receive<'a>(
            &'a self,
            reader: &'a mut (dyn AsyncRead + Unpin + Send),
        ) -> crate::transfer::TransferFuture<'a> {
            Box::pin(async move {
                use sha2::{Digest as _, Sha256};
                let mut digest = Sha256::new();
                let mut size = 0_u64;
                let mut buffer = [0; 65536];
                loop {
                    let count = reader.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    size = size.checked_add(count as u64).unwrap();
                    digest.update(buffer.get(..count).unwrap());
                }
                Ok(crate::action::FileIdentity {
                    uri: String::new(),
                    bytes: size,
                    sha256: digest
                        .finalize()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                })
            })
        }
    }

    fn path(raw: &str) -> RemotePath {
        RemotePath::parse(raw).unwrap()
    }

    /// The length is rejected before it reaches the SFTP decoder. Testing only
    /// the final listing size would miss the decoder's allocation from this
    /// target-controlled field.
    #[tokio::test]
    async fn an_oversized_sftp_frame_is_rejected_before_its_header_is_exposed() {
        let (mut target, stream) = tokio::io::duplex(64);
        target
            .write_all(&MAX_SFTP_FRAME_BYTES.saturating_add(1).to_be_bytes())
            .await
            .unwrap();
        drop(target);

        let mut guarded = BoundedSftpStream::new(stream);
        let mut header = [0_u8; 4];
        let refused = guarded.read_exact(&mut header).await.unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert_eq!(header, [0; 4], "the rejected header reached the decoder");
    }

    /// Valid frames cross the guard unchanged, including a second header after
    /// the first body. The guard is a framing boundary, not a new protocol.
    #[tokio::test]
    async fn bounded_sftp_frames_cross_the_guard_unchanged() {
        let (mut target, stream) = tokio::io::duplex(64);
        let expected = [
            3_u32.to_be_bytes().as_slice(),
            b"abc",
            2_u32.to_be_bytes().as_slice(),
            b"de",
        ]
        .concat();
        target.write_all(&expected).await.unwrap();
        drop(target);

        let mut guarded = BoundedSftpStream::new(stream);
        let mut actual = vec![0_u8; expected.len()];
        guarded.read_exact(&mut actual).await.unwrap();

        assert_eq!(actual, expected);
    }

    #[test]
    fn only_an_unusable_path_is_refused() {
        for (raw, expected) in [
            ("", PathError::Empty),
            ("etc/hosts", PathError::NotAbsolute),
            ("../etc/hosts", PathError::NotAbsolute),
            ("/etc/ho\0sts", PathError::InteriorNul),
        ] {
            assert_eq!(RemotePath::parse(raw), Err(expected), "accepted {raw:?}");
        }
        assert_eq!(
            RemotePath::parse(&"/".repeat(PATH_MAX + 1)),
            Err(PathError::TooLong { max: PATH_MAX })
        );

        assert!(serde_json::from_str::<RemotePath>(r#""../etc/passwd""#).is_err());
    }

    /// `/app/link/../file` is `/real/file`; simplified as text it would be
    /// `/app/file`, so the contents show which path the target was sent.
    #[tokio::test]
    async fn the_target_resolves_paths_as_written() {
        let root = scratch();
        for directory in ["app", "real/sub"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::os::unix::fs::symlink("../real/sub", root.join("app/link")).unwrap();
        std::fs::write(root.join("app/file"), b"decoy").unwrap();
        std::fs::write(root.join("real/file"), b"right").unwrap();
        let connection = served(&root).await;
        let odd = path("/app//link/./../file");
        let read = download(&connection, &odd, &HashSink, DownloadWindow::default());
        assert_eq!(
            read.await.unwrap(),
            crate::transfer::identity(String::new(), b"right")
        );
        let listing = inspect(
            &connection,
            &path("/app/"),
            InfoOperation::List,
            1 << 20,
            DownloadWindow::default(),
            Arc::default(),
        )
        .await;
        assert!(matches!(
            listing.unwrap(),
            FileInfo::List { entries, .. } if entries.len() == 2
        ));

        let replace = async |remote: &str, stage: &str| {
            let mut input =
                crate::transfer::PreparedUpload::new(String::new(), b"new".to_vec()).unwrap();
            let progress = Progress::default();
            let (remote, stage) = (path(remote), path(stage));
            let result = upload_with_staging(
                &connection,
                &remote,
                &mut input,
                true,
                Some(&stage),
                &progress,
            );
            (result.await, progress.writing.load(Ordering::Acquire))
        };
        let contents = |file: &str| std::fs::read(root.join(file)).unwrap();

        // One file under two spellings: an existing one is kept, and a new one
        // survives being renamed to itself.
        let (refused, _) = replace(odd.as_str(), "/real/file").await;
        assert_eq!(refused.unwrap_err().cause, Failure::AlreadyExists);
        assert_eq!(contents("real/file"), b"right");
        replace("/real/fresh", "/real/./fresh").await.0.unwrap();
        assert_eq!(contents("real/fresh"), b"new");

        // One directory under two spellings.
        replace(odd.as_str(), "/real/stage").await.0.unwrap();
        assert_eq!(contents("real/file"), b"new");
        assert_eq!(contents("app/file"), b"decoy");

        // These name no file to write.
        for directory in ["/real/file/", "/real/", "/real/.", "/real/sub/..", "/gone/"] {
            let (refused, may_be_partial) = replace(directory, "/real/stage").await;
            assert!(refused.is_err(), "{directory}");
            assert!(!may_be_partial, "{directory}");
        }
        assert!(!root.join("real/stage").exists());
        assert_eq!(contents("real/file"), b"new");
        std::fs::remove_dir_all(root).unwrap();
    }
}
