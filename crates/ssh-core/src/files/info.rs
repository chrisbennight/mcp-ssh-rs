//! Bounded metadata and directory reads over the raw SFTP interface.

use std::sync::Arc;

use russh_sftp::{
    client::RawSftpSession,
    protocol::{FileAttributes, StatusCode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;

use super::{FileError, RemotePath, binary_stream, download_bounded, failed, said, unavailable};
use crate::{
    connect::Connection,
    transfer::{DownloadSink, Failure, TransferFuture},
};

/// The largest listing kept in an audit record, as encoded there. The caller's
/// own result is bounded by the output limit instead.
const RECORDED_LISTING_BYTES: usize = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InfoOperation {
    Stat,
    List,
    Checksum,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub kind: FileKind,
    pub bytes: Option<u64>,
    pub permissions: Option<u32>,
    pub modified: Option<u32>,
}

impl From<FileAttributes> for Metadata {
    fn from(attributes: FileAttributes) -> Self {
        Self {
            kind: match attributes.permissions.map(|mode| mode & 0o170000) {
                Some(0o100000) => FileKind::File,
                Some(0o040000) => FileKind::Directory,
                Some(0o120000) => FileKind::Symlink,
                _ => FileKind::Other,
            },
            bytes: attributes.size,
            permissions: attributes.permissions.map(|mode| mode & 0o7777),
            modified: attributes.mtime,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DirectoryEntry {
    /// Absent only in records written by versions that withheld some names.
    pub name: Option<String>,
    /// For a symbolic link, describes the link itself and not what it points to.
    pub metadata: Metadata,
}

impl DirectoryEntry {
    /// Its size in a listing's JSON, with the separator.
    fn encoded_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |json| json.len().saturating_add(1))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileInfo {
    Stat {
        metadata: Metadata,
    },
    List {
        entries: Vec<DirectoryEntry>,
        /// True when the output limit left some entries out.
        truncated: bool,
    },
    Checksum {
        bytes: u64,
        sha256: String,
    },
}

impl FileInfo {
    /// Checks metadata recovered from an external audit source.
    pub fn is_bounded(&self) -> bool {
        match self {
            Self::Stat { .. } => true,
            Self::List { entries, .. } => {
                entries.iter().all(|entry| {
                    let name = entry.name.as_deref().unwrap_or_default();
                    name.len() <= 4096 && !name.contains(['/', '\0'])
                }) && fitting(entries, RECORDED_LISTING_BYTES) == entries.len()
            }
            Self::Checksum { sha256, .. } => {
                sha256.len() == 64
                    && sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
        }
    }

    /// The copy an audit record keeps, which marks a shortened listing.
    pub(crate) fn recorded(&self) -> Self {
        let mut kept = self.clone();
        if let Self::List { entries, truncated } = &mut kept {
            let fitting = fitting(entries, RECORDED_LISTING_BYTES);
            *truncated |= fitting < entries.len();
            entries.truncate(fitting);
        }
        kept
    }
}

/// How many entries from the start fit in `limit` bytes.
fn fitting(entries: &[DirectoryEntry], limit: usize) -> usize {
    let mut used = 0_usize;
    entries
        .iter()
        .take_while(|entry| {
            used = used.saturating_add(entry.encoded_bytes());
            used <= limit
        })
        .count()
}

pub(crate) async fn inspect(
    connection: &Connection,
    path: &RemotePath,
    operation: InfoOperation,
    checksum_limit: u64,
    listing_limit: usize,
    window: super::DownloadWindow,
    bytes: Arc<std::sync::atomic::AtomicU64>,
) -> Result<FileInfo, FileError> {
    if operation == InfoOperation::Checksum {
        let sink = crate::transfer::CountingSink {
            inner: Arc::new(ChecksumSink(checksum_limit)),
            bytes,
        };
        // One extra byte distinguishes an exact fit from an oversized file.
        // Apply this budget to scheduling as well as the hashing sink.
        let read_limit = checksum_limit.checked_add(1).ok_or(Failure::TooLarge)?;
        let digest = download_bounded(connection, path, &sink, window, Some(read_limit)).await?;
        return Ok(FileInfo::Checksum {
            bytes: digest.bytes,
            sha256: digest.sha256,
        });
    }
    let raw = RawSftpSession::new(binary_stream(connection).await?);
    raw.init().await.map_err(|source| unavailable(&source))?;
    let result = async {
        if operation == InfoOperation::Stat {
            let found = raw.stat(path.as_str()).await.map_err(|source| {
                failed(
                    &format!("Reading the metadata of {:?}", path.as_str()),
                    &source,
                )
            })?;
            return Ok(FileInfo::Stat {
                metadata: found.attrs.into(),
            });
        }
        let listing = format!("Listing {:?}", path.as_str());
        let handle = raw
            .opendir(path.as_str())
            .await
            .map_err(|source| failed(&listing, &source))?
            .handle;
        let invalid = |what: &str| FileError {
            cause: Failure::RemoteIo,
            detail: format!("{listing} failed; the target sent {what}."),
        };
        let mut entries = Vec::new();
        let mut used = 0_usize;
        let mut truncated = false;
        'read: loop {
            let packet = match raw.readdir(&handle).await {
                Ok(packet) => packet,
                Err(source) if said(&source, StatusCode::Eof) => break,
                Err(source) => return Err(failed(&listing, &source)),
            };
            if packet.files.is_empty() {
                return Err(invalid("a directory reply without entries"));
            }
            for file in packet.files {
                if file.filename == "." || file.filename == ".." {
                    continue;
                }
                if file.filename.len() > 4096 || file.filename.contains(['/', '\0']) {
                    return Err(invalid("a file name that is not valid"));
                }
                let entry = DirectoryEntry {
                    name: Some(file.filename),
                    metadata: file.attrs.into(),
                };
                used = used.saturating_add(entry.encoded_bytes());
                if used > listing_limit {
                    truncated = true;
                    break 'read;
                }
                entries.push(entry);
            }
        }
        // The session owns its directory handle and closes it on teardown.
        Ok(FileInfo::List { entries, truncated })
    }
    .await;
    let _ = raw.close_session();
    result
}

struct ChecksumSink(u64);
impl DownloadSink for ChecksumSink {
    fn receive<'a>(
        &'a self,
        reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
    ) -> TransferFuture<'a> {
        Box::pin(async move {
            let mut digest = Sha256::new();
            let mut bytes = 0_u64;
            let mut buffer = vec![0_u8; 64 << 10];
            loop {
                let read = reader
                    .read(&mut buffer)
                    .await
                    .map_err(|_| Failure::RemoteIo)?;
                if read == 0 {
                    break;
                }
                bytes = bytes.checked_add(read as u64).ok_or(Failure::TooLarge)?;
                if bytes > self.0 {
                    return Err(Failure::TooLarge.into());
                }
                digest.update(buffer.get(..read).ok_or(Failure::RemoteIo)?);
            }
            Ok(crate::action::FileIdentity {
                uri: String::new(),
                bytes,
                sha256: digest
                    .finalize()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            })
        })
    }
}
