//! Bounded byte storage and the upstream Waygate file-transfer protocol.

use crate::disk::{DiskFile, Snapshot};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::TryStreamExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use ssh_core::{
    PrincipalId,
    clock::Clock,
    files::FileError,
    transfer::{DownloadSink, Failure, TransferFuture},
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq as _;
use tokio_util::io::StreamReader;

pub mod s3;

pub const AUTHORIZE_UPLOAD: &str = "files/authorizeUpload";
pub const AUTHORIZE_DOWNLOAD: &str = "files/authorizeDownload";
const URI_PREFIX: &str = "mcp-file://mcp-ssh/";
const HEADER: &str = "x-mcp-transfer-credential";
const TTL: u64 = 300_000;

#[derive(Clone, Debug)]
pub struct TransferSettings {
    pub max_bytes: u64,
    pub timeout: std::time::Duration,
    pub staging: std::path::PathBuf,
    /// Milliseconds a reference lasts once issued, and again once filled.
    pub reference_life: u64,
    pub slots: usize,
    pub slots_per_principal: usize,
}
impl Default for TransferSettings {
    fn default() -> Self {
        Self {
            max_bytes: 2_000_000_000,
            timeout: std::time::Duration::from_secs(1800),
            staging: std::env::temp_dir(),
            reference_life: TTL,
            slots: MAX_ITEMS,
            slots_per_principal: OWNER_ITEMS,
        }
    }
}
const MAX_ITEMS: usize = 16;
const OWNER_ITEMS: usize = 4;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema, PartialEq, Eq)]
pub struct FileDigest {
    pub algorithm: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Reference {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<FileDigest>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadParams {
    #[serde(rename = "_meta")]
    pub meta: Option<serde_json::Value>,
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub size: Option<u64>,
    pub digest: Option<FileDigest>,
}

#[derive(Serialize)]
pub struct Descriptor {
    pub transport: &'static str,
    pub method: &'static str,
    pub url: String,
    // Deliberately no Debug implementation: headers contain a byte-transfer credential.
    pub headers: HashMap<String, String>,
}

#[derive(Serialize)]
pub struct UploadResult {
    pub file: Reference,
    pub upload: Descriptor,
}
#[derive(Serialize)]
pub struct DownloadResult {
    pub file: Reference,
    pub download: Descriptor,
    pub sensitivity: &'static str,
}

struct Ticketed {
    id: String,
    bytes: Option<Arc<Snapshot>>,
    /// Sending every byte withdraws the reference: it was made for its caller
    /// to collect, not to be placed on a target.
    release_on_delivery: bool,
}

struct Ticket {
    id: String,
    credential: [u8; 32],
}
enum Content {
    Pending,
    Receiving,
    Ready(Arc<Snapshot>),
}

impl Content {
    fn not_ready(&self) -> TransferError {
        TransferError::Unknown(
            match self {
                Self::Pending => "no bytes have arrived for it yet",
                Self::Receiving => "its bytes are still arriving",
                Self::Ready(_) => "it is already filled",
            }
            .to_owned(),
        )
    }
}

fn unpublished(detail: String) -> FileError {
    FileError::new(Failure::PublicationUnavailable, detail)
}

fn withdrawn() -> FileError {
    unpublished("The file reference was withdrawn or already filled.".to_owned())
}

fn not_a_reference(uri: &str) -> TransferError {
    TransferError::Unknown(format!(
        "{uri:?} is not a reference this service issued for this use"
    ))
}

fn no_object_storage() -> TransferError {
    TransferError::Unknown("object storage is not configured".to_owned())
}
struct Item {
    published: Arc<tokio::sync::OnceCell<()>>,
    local_file: Option<crate::local_files::OwnedFile>,
    owner: PrincipalId,
    created: u64,
    reference: Reference,
    content: Content,
    upload: bool,
    active: Option<Arc<DiskFile>>,
    ticket: Option<Ticket>,
    cleaning: bool,
    /// No new use may start: its transfer was abandoned, its upload reached
    /// the target, or its caller received every byte. It stays charged only
    /// while work in progress holds storage.
    withdrawn: bool,
    /// Approval requests an upload of this file waits on, each with the time
    /// its approval can no longer be used.
    approvals: HashMap<String, u64>,
}

impl Item {
    fn expired(&self, now: u64, life: u64) -> bool {
        now.saturating_sub(self.created) >= life && self.approvals.values().all(|end| now >= *end)
    }

    fn complete(
        &mut self,
        snapshot: Arc<Snapshot>,
        digest: FileDigest,
        local_file: Option<crate::local_files::OwnedFile>,
        now: u64,
    ) -> Result<ssh_core::action::FileIdentity, FileError> {
        // A successful rename must stay tracked even if receiving was cancelled during publication.
        self.local_file = local_file;
        if !matches!(self.content, Content::Receiving) {
            return Err(withdrawn());
        }
        let identity = snapshot.identity(self.reference.uri.clone());
        self.reference.size = Some(snapshot.size);
        self.reference.digest = Some(digest);
        self.content = Content::Ready(snapshot);
        self.active = None;
        // Completed content gets the full delivery window, independently of transfer duration.
        self.created = now;
        Ok(identity)
    }
}

/// Every reserved item is charged at the full byte ceiling, including in-flight uploads and downloads.
pub struct Transfers {
    s3: Option<Arc<s3::Storage>>,
    clock: Arc<dyn Clock>,
    origin: String,
    local: Option<Arc<crate::local_files::LocalFiles>>,
    items: Arc<Mutex<HashMap<String, Item>>>,
    settings: TransferSettings,
    staging: Arc<std::fs::File>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum TransferError {
    #[error("file reference is unavailable: {0}")]
    Unknown(String),
    #[error(
        "file reference is unavailable; references expire {seconds} seconds after they are issued or filled, and are released once their file is delivered. Send or download the file again"
    )]
    Gone { seconds: u64 },
    #[error(
        "all {limit} file slots for {whom} are in use; a slot frees when its download has been fetched in full, when an upload using it succeeds, or when its reference expires after {seconds} seconds, or later if an upload is waiting for approval"
    )]
    Capacity {
        limit: usize,
        whom: &'static str,
        seconds: u64,
    },
    #[error("file size or metadata exceeds its configured limit: {0}")]
    Limit(String),
    #[error("file size or SHA-256 digest does not match the declared content: {0}")]
    Integrity(String),
    #[error("could not stage the file or verify its size and SHA-256 digest: {0}")]
    Staging(FileError),
    #[error(
        "file transfer origin must be an HTTP(S) origin without credentials, path, query, or fragment: {0}"
    )]
    Origin(String),
    #[error("file storage is unavailable: {0}")]
    Storage(String),
}

impl Transfers {
    pub fn new(clock: Arc<dyn Clock>, origin: &str) -> Result<Self, TransferError> {
        Self::configured(clock, origin, TransferSettings::default())
    }

    pub fn configured(
        clock: Arc<dyn Clock>,
        origin: &str,
        settings: TransferSettings,
    ) -> Result<Self, TransferError> {
        let staging = crate::disk::directory(&settings.staging).map_err(|error| {
            TransferError::Storage(format!("{}: {error}", settings.staging.display()))
        })?;
        let url =
            url::Url::parse(origin).map_err(|error| TransferError::Origin(error.to_string()))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            // Not repeated, because the address may hold a password.
            return Err(TransferError::Origin(
                "the address has one of those parts, no host, or another scheme".to_owned(),
            ));
        }
        Ok(Self {
            clock,
            s3: None,
            origin: url.as_str().trim_end_matches('/').to_owned(),
            local: None,
            items: Arc::new(Mutex::new(HashMap::new())),
            staging,
            settings,
        })
    }

    pub fn local(clock: Arc<dyn Clock>, root: &std::path::Path) -> std::io::Result<Self> {
        Self::local_configured(clock, root, TransferSettings::default())
    }
    pub fn local_configured(
        clock: Arc<dyn Clock>,
        root: &std::path::Path,
        settings: TransferSettings,
    ) -> std::io::Result<Self> {
        let local = crate::local_files::LocalFiles::new(root)?;
        let staging = local.staging()?;
        // Local outputs share the publication filesystem for atomic rename without copying.
        let probe = crate::disk::directory(root)?;
        drop(probe);
        Ok(Self {
            clock,
            s3: None,
            origin: String::new(),
            local: Some(Arc::new(local)),
            items: Arc::new(Mutex::new(HashMap::new())),
            staging,
            settings,
        })
    }
    pub(crate) fn with_s3(mut self, s3: Option<Arc<s3::Storage>>) -> Self {
        self.s3 = s3;
        self
    }
    pub fn s3_enabled(&self) -> bool {
        self.s3.is_some()
    }

    pub const fn is_local(&self) -> bool {
        self.local.is_some()
    }

    pub fn storage_usage(&self) -> (u64, u64, u64) {
        let items = self
            .items
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len() as u64;
        let snapshots = self
            .local
            .as_ref()
            .map_or(0, |local| local.reserved_inputs());
        (
            items
                .saturating_add(snapshots)
                .saturating_mul(self.settings.max_bytes),
            items,
            snapshots,
        )
    }

    /// The validated byte ceiling shared by transfer admission and discovery.
    pub const fn max_bytes(&self) -> u64 {
        self.settings.max_bytes
    }

    async fn reserve(
        &self,
        owner: &PrincipalId,
        params: UploadParams,
        upload: bool,
        s3: bool,
    ) -> Result<String, TransferError> {
        if s3 && self.s3.is_none() {
            return Err(no_object_storage());
        }
        if let Some(size) = params.size
            && size > self.settings.max_bytes
        {
            return Err(TransferError::Limit(format!(
                "the file has {size} bytes and the limit is {}",
                self.settings.max_bytes
            )));
        }
        for (field, value) in [("name", &params.name), ("media type", &params.mime_type)] {
            if let Some(value) = value
                && value.len() > 255
            {
                return Err(TransferError::Limit(format!(
                    "the {field} has {} bytes and the limit is 255",
                    value.len()
                )));
            }
        }
        if let Some(digest) = &params.digest {
            if digest.algorithm != "sha-256" {
                return Err(TransferError::Integrity(format!(
                    "digest algorithm {:?} is not sha-256",
                    digest.algorithm
                )));
            }
            let length = URL_SAFE_NO_PAD
                .decode(&digest.value)
                .map_err(|error| {
                    TransferError::Integrity(format!(
                        "digest {:?} is not unpadded base64url: {error}",
                        digest.value
                    ))
                })?
                .len();
            if length != 32 {
                return Err(TransferError::Integrity(format!(
                    "the digest has {length} bytes instead of 32"
                )));
            }
        }
        self.sweep().await;
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let now = self.clock.now();
        let yours = items.values().filter(|item| item.owner == *owner).count();
        for (used, limit, whom) in [
            (yours, self.settings.slots_per_principal, "one caller"),
            (items.len(), self.settings.slots, "the whole service"),
        ] {
            if used >= limit {
                return Err(TransferError::Capacity {
                    limit,
                    whom,
                    seconds: self.settings.reference_life / 1_000,
                });
            }
        }
        let id = token();
        items.insert(
            id.clone(),
            Item {
                published: Arc::default(),
                local_file: None,
                cleaning: false,
                withdrawn: false,
                approvals: HashMap::new(),
                owner: owner.clone(),
                created: now,
                upload,
                ticket: None,
                active: None,
                content: Content::Pending,
                reference: Reference {
                    uri: match &self.local {
                        Some(local) => local
                            .uri(&id)
                            .map_err(|error| TransferError::Storage(error.to_string()))?,
                        None if s3 => format!("{}{id}", s3::PREFIX),
                        None => format!("{URI_PREFIX}{id}"),
                    },
                    name: params.name,
                    mime_type: params.mime_type,
                    size: params.size,
                    digest: params.digest,
                },
            },
        );
        Ok(id)
    }

    pub async fn authorize_upload(
        &self,
        owner: &PrincipalId,
        params: UploadParams,
    ) -> Result<UploadResult, TransferError> {
        if self.local.is_some() {
            return Err(TransferError::Unknown(
                "this service reads files from its shared directory and issues no upload links"
                    .to_owned(),
            ));
        }
        let id = self.reserve(owner, params, true, false).await?;
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let item = items.get_mut(&id).ok_or_else(|| self.gone())?;
        let upload = self.issue(item, "PUT");
        Ok(UploadResult {
            file: item.reference.clone(),
            upload,
        })
    }

    pub fn authorize_download(
        &self,
        owner: &PrincipalId,
        uri: &str,
    ) -> Result<DownloadResult, TransferError> {
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let item = self.owned(&mut items, owner, uri)?;
        if !uri.starts_with(URI_PREFIX) {
            return Err(not_a_reference(uri));
        }
        if !matches!(item.content, Content::Ready(_)) {
            return Err(item.content.not_ready());
        }
        let download = self.issue(item, "GET");
        Ok(DownloadResult {
            file: item.reference.clone(),
            download,
            sensitivity: "secret",
        })
    }

    fn issue(&self, item: &mut Item, method: &'static str) -> Descriptor {
        let id = token();
        let credential = token();
        item.ticket = Some(Ticket {
            id: id.clone(),
            credential: hash(credential.as_bytes()),
        });
        Descriptor {
            transport: "http",
            method,
            url: format!("{}/files/bytes/{id}", self.origin),
            headers: HashMap::from([(HEADER.to_owned(), credential)]),
        }
    }

    fn owned<'a>(
        &self,
        items: &'a mut HashMap<String, Item>,
        owner: &PrincipalId,
        uri: &str,
    ) -> Result<&'a mut Item, TransferError> {
        let id = uri
            .strip_prefix(URI_PREFIX)
            .or_else(|| uri.strip_prefix(s3::PREFIX))
            .ok_or_else(|| not_a_reference(uri))?;
        items
            .get_mut(id)
            .filter(|item| {
                item.reference.uri == uri
                    && !item.cleaning
                    && !item.withdrawn
                    && item.owner == *owner
                    && !self.expired(item)
            })
            .ok_or_else(|| self.gone())
    }

    fn expired(&self, item: &Item) -> bool {
        item.expired(self.clock.now(), self.settings.reference_life)
    }

    const fn gone(&self) -> TransferError {
        TransferError::Gone {
            seconds: self.settings.reference_life / 1_000,
        }
    }

    /// Keeps an upload's file while `request` can still be approved or its
    /// approval used, which is at most `remaining` milliseconds. Zero lets it go.
    ///
    /// A gateway may send the same file under a new reference with each retry,
    /// so only the newest one is kept for a request.
    pub(crate) fn keep_for_approval(&self, uri: &str, request: &str, remaining: u64) {
        let id = match &self.local {
            Some(local) => local.output_id(uri),
            None => uri
                .strip_prefix(URI_PREFIX)
                .or_else(|| uri.strip_prefix(s3::PREFIX))
                .map(str::to_owned),
        };
        let Some(id) = id else { return };
        let end = self.clock.now().saturating_add(remaining);
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        for item in items.values_mut() {
            item.approvals.remove(request);
        }
        if let Some(item) = items.get_mut(&id) {
            item.approvals.insert(request.to_owned(), end);
        }
    }

    pub async fn input(
        &self,
        owner: &PrincipalId,
        uri: &str,
    ) -> Result<ssh_core::transfer::PreparedUpload, TransferError> {
        if let Some(local) = &self.local {
            let source = self.local_source(uri)?;
            return tokio::time::timeout(
                self.settings.timeout,
                local.read_pinned(
                    uri,
                    Arc::clone(&self.staging),
                    self.settings.max_bytes,
                    source,
                ),
            )
            .await
            .map_err(|_| {
                TransferError::Storage(format!(
                    "reading {uri} did not finish within {} seconds",
                    self.settings.timeout.as_secs()
                ))
            })?
            .map_err(|error| TransferError::Unknown(format!("{uri}: {error}")));
        }
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let item = self.owned(&mut items, owner, uri)?;
        let Content::Ready(bytes) = &item.content else {
            return Err(item.content.not_ready());
        };
        let input = ssh_core::transfer::PreparedUpload::from_reader(
            bytes.identity(uri.to_owned()),
            bytes.reader(),
        );
        // Only references made to upload are released here. Downloads also
        // serve as sources, but they are still owed to the caller until it
        // fetches them.
        if !item.upload {
            return Ok(input);
        }
        let shared = Arc::clone(&self.items);
        let id = uri
            .strip_prefix(URI_PREFIX)
            .or_else(|| uri.strip_prefix(s3::PREFIX))
            .ok_or_else(|| not_a_reference(uri))?
            .to_owned();
        Ok(input.released_on_success(move || withdraw_delivered(&shared, &id)))
    }

    pub(crate) async fn file_destination(
        self: &Arc<Self>,
        owner: &PrincipalId,
        name: Option<String>,
        s3: bool,
    ) -> Result<Arc<dyn DownloadSink>, TransferError> {
        let id = self
            .reserve(
                owner,
                UploadParams {
                    name,
                    ..UploadParams::default()
                },
                false,
                s3,
            )
            .await?;
        Ok(Arc::new(Destination {
            store: Arc::clone(self),
            id,
        }))
    }

    async fn receive(
        &self,
        id: &str,
        reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    ) -> Result<ssh_core::action::FileIdentity, FileError> {
        let disk = crate::disk::allocate(Arc::clone(&self.staging), None, self.local.is_some())
            .await
            .map_err(|error| unpublished(format!("Creating a staging file failed: {error}.")))?;
        {
            let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
            let item = items.get_mut(id).ok_or_else(withdrawn)?;
            if !matches!(item.content, Content::Receiving) {
                return Err(withdrawn());
            }
            item.active = Some(Arc::clone(&disk));
        }
        let snapshot = crate::disk::receive(disk, reader, self.settings.max_bytes).await?;
        let digest = FileDigest {
            algorithm: "sha-256".to_owned(),
            value: URL_SAFE_NO_PAD.encode(snapshot.digest),
        };
        {
            let items = self.items.lock().unwrap_or_else(|error| error.into_inner());
            let item = items.get(id).ok_or_else(withdrawn)?;
            if let Some(size) = item.reference.size
                && size != snapshot.size
            {
                return Err(unpublished(format!(
                    "The declared size is {size} bytes and {} arrived.",
                    snapshot.size
                )));
            }
            if let Some(expected) = &item.reference.digest
                && *expected != digest
            {
                return Err(unpublished(format!(
                    "The declared SHA-256 digest is {} and the content has {}.",
                    expected.value, digest.value
                )));
            }
        }
        let local = self.local.clone();
        let items = Arc::clone(&self.items);
        let clock = Arc::clone(&self.clock);
        let id = id.to_owned();
        // Publication and its state transition finish together, even if the caller is cancelled.
        tokio::task::spawn_blocking(move || {
            let local_file = match local {
                Some(local) => Some(local.publish(&id, &snapshot).map_err(|error| {
                    unpublished(format!(
                        "Moving the file into the shared directory failed: {error}."
                    ))
                })?),
                None => None,
            };
            let mut items = items.lock().unwrap_or_else(|error| error.into_inner());
            let item = items.get_mut(&id).ok_or_else(withdrawn)?;
            item.complete(snapshot, digest, local_file, clock.now())
        })
        .await
        .map_err(|error| unpublished(format!("The publishing worker failed: {error}.")))?
    }

    fn take_ticket(
        &self,
        id: &str,
        credential: &str,
        upload: bool,
    ) -> Result<Ticketed, TransferError> {
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let (key, item) = items
            .iter_mut()
            .find(|(_, item)| item.ticket.as_ref().is_some_and(|ticket| ticket.id == id))
            .ok_or_else(|| {
                TransferError::Unknown(
                    "no open link has this address; it was never issued, was already used, was replaced by a newer one, or expired"
                        .to_owned(),
                )
            })?;
        let ticket = item.ticket.as_ref().ok_or_else(|| self.gone())?;
        if !bool::from(hash(credential.as_bytes()).ct_eq(&ticket.credential)) {
            return Err(TransferError::Unknown(format!(
                "the {HEADER} header does not hold the value issued with this link"
            )));
        }
        if item.cleaning || item.withdrawn || self.expired(item) {
            return Err(self.gone());
        }
        let bytes = match &item.content {
            Content::Pending if upload && item.upload => None,
            Content::Ready(bytes) if !upload => Some(Arc::clone(bytes)),
            _ => {
                return Err(TransferError::Unknown(format!(
                    "this link was issued for {} only",
                    if upload { "GET" } else { "PUT" }
                )));
            }
        };
        item.ticket = None;
        if upload {
            item.content = Content::Receiving;
        }
        Ok(Ticketed {
            id: key.clone(),
            bytes,
            release_on_delivery: !upload && !item.upload,
        })
    }

    fn local_source(&self, uri: &str) -> Result<Option<Arc<Snapshot>>, TransferError> {
        let Some(id) = self.local.as_ref().and_then(|local| local.output_id(uri)) else {
            return Ok(None);
        };
        let items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        let item = items.get(&id).ok_or_else(|| self.gone())?;
        if item.cleaning || self.expired(item) {
            return Err(self.gone());
        }
        match &item.content {
            Content::Ready(snapshot) => Ok(Some(Arc::clone(snapshot))),
            content => Err(content.not_ready()),
        }
    }

    fn abandon(&self, id: &str) {
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(item) = items.get_mut(id) {
            if matches!(item.content, Content::Ready(_)) {
                return;
            }
            item.content = Content::Pending;
            item.withdrawn = true;
            // Empty reservations have no filesystem work to defer.
            if item.active.is_none() && !item.cleaning {
                items.remove(id);
            }
        }
    }

    pub async fn sweep(&self) {
        let now = self.clock.now();
        let pending = {
            let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
            items
                .iter_mut()
                .filter_map(|(id, item)| {
                    if item.cleaning || retained(item, now, self.settings.reference_life) {
                        return None;
                    }
                    item.cleaning = true;
                    Some((
                        id.clone(),
                        item.active.take(),
                        item.local_file.take(),
                        std::mem::replace(&mut item.content, Content::Pending),
                    ))
                })
                .collect::<Vec<_>>()
        };
        if pending.is_empty() {
            return;
        }
        let items = Arc::clone(&self.items);
        // This worker owns cleanup and reconciliation even if its awaiting caller is cancelled.
        let cleanup = tokio::task::spawn_blocking(move || {
            for (id, disk, file, content) in pending {
                let removed = disk.as_ref().map_or(Ok(()), |disk| disk.remove())
                    .and_then(|()| file.as_ref().map_or(Ok(()), |file| file.remove()));
                match removed {
                    Ok(()) => {
                        // Close the last handles before releasing the reservation, outside the mutex.
                        drop((disk, file, content));
                        items.lock().unwrap_or_else(|error| error.into_inner()).remove(&id);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not remove expired file; retaining its reservation");
                        let mut items = items.lock().unwrap_or_else(|error| error.into_inner());
                        if let Some(item) = items.get_mut(&id) {
                            item.active = disk;
                            item.local_file = file;
                            item.content = content;
                            item.cleaning = false;
                        }
                    }
                }
            }
        }).await;
        if let Err(error) = cleanup {
            tracing::error!(%error, "file cleanup worker failed");
        }
    }
}

/// Withdraws a reference whose content has reached where it was going: an
/// upload placed on its target, or a download fetched in full.
///
/// The store is a transfer buffer, so the slot goes back to its owner at the
/// next admission. Other work still reading the same bytes keeps them charged
/// until it finishes.
fn withdraw_delivered(items: &Mutex<HashMap<String, Item>>, id: &str) {
    let mut items = items.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(item) = items.get_mut(id)
        && matches!(item.content, Content::Ready(_))
    {
        item.withdrawn = true;
    }
}

fn retained(item: &Item, now: u64, life: u64) -> bool {
    (!item.withdrawn && !item.expired(now, life))
        || matches!(item.content, Content::Receiving)
        || item
            .active
            .as_ref()
            .is_some_and(|disk| Arc::strong_count(disk) > 1)
        || matches!(&item.content, Content::Ready(bytes) if Arc::strong_count(bytes) > 1 || Arc::strong_count(&bytes.disk) > 1)
}

struct Destination {
    store: Arc<Transfers>,
    id: String,
}
impl DownloadSink for Destination {
    fn receive<'a>(
        &'a self,
        reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
    ) -> TransferFuture<'a> {
        Box::pin(async move {
            {
                let mut items = self
                    .store
                    .items
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let item = items
                    .get_mut(&self.id)
                    .filter(|item| !item.cleaning && !self.store.expired(item))
                    .ok_or_else(|| {
                        FileError::new(
                            Failure::PublicationUnavailable,
                            format!(
                                "The file reference expired before the transfer started; references last {} seconds.",
                                self.store.settings.reference_life / 1_000
                            ),
                        )
                    })?;
                if item.withdrawn || !matches!(item.content, Content::Pending) || item.upload {
                    return Err(withdrawn());
                }
                item.content = Content::Receiving;
            }
            let receiving = Receiving {
                store: Arc::clone(&self.store),
                id: self.id.clone(),
            };
            receiving.store.receive(&receiving.id, reader).await
        })
    }
}
impl Drop for Destination {
    fn drop(&mut self) {
        self.store.abandon(&self.id);
    }
}

struct Receiving {
    store: Arc<Transfers>,
    id: String,
}
impl Drop for Receiving {
    fn drop(&mut self) {
        self.store.abandon(&self.id);
    }
}

pub fn routes(store: Arc<Transfers>) -> Router {
    if store.is_local() {
        return Router::new();
    }
    Router::new()
        .route("/files/bytes/{id}", get(download).put(upload))
        .with_state(store)
}

/// The answer for a link that cannot be used, and which check it failed.
fn unavailable(why: &TransferError) -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        format!("This link cannot be used: {why}. Request a new link.\n"),
    )
        .into_response()
}

fn credential(headers: &HeaderMap) -> Result<&str, TransferError> {
    headers
        .get(HEADER)
        .ok_or_else(|| {
            TransferError::Unknown(format!(
                "the request lacks the {HEADER} header issued with it"
            ))
        })?
        .to_str()
        .map_err(|error| TransferError::Unknown(format!("the {HEADER} header: {error}")))
}

async fn download(
    State(store): State<Arc<Transfers>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    let ticket =
        credential(&headers).and_then(|credential| store.take_ticket(&id, credential, false));
    match ticket {
        Ok(Ticketed {
            id,
            bytes: Some(bytes),
            release_on_delivery,
        }) => (
            [
                ("content-type", "application/octet-stream"),
                ("cache-control", "no-store"),
            ],
            Body::from_stream(Delivery {
                bytes: bytes.chunks(),
                size: bytes.size,
                sent: 0,
                release: release_on_delivery.then(|| {
                    let items = Arc::clone(&store.items);
                    Box::new(move || withdraw_delivered(&items, &id)) as Box<_>
                }),
            }),
        )
            .into_response(),
        Ok(Ticketed { bytes: None, .. }) => unavailable(&Content::Pending.not_ready()),
        Err(why) => unavailable(&why),
    }
}

/// A download body that withdraws its reference once every byte has been sent.
///
/// A body that fails, or that a disconnecting client drops before its end,
/// leaves the reference able to issue another ticket for a retry.
struct Delivery {
    bytes: futures_util::stream::BoxStream<'static, std::io::Result<axum::body::Bytes>>,
    size: u64,
    sent: u64,
    release: Option<Box<dyn FnOnce() + Send>>,
}

impl futures_util::Stream for Delivery {
    type Item = std::io::Result<axum::body::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let next = std::task::ready!(std::pin::Pin::new(&mut self.bytes).poll_next(context));
        match &next {
            Some(Ok(chunk)) => self.sent = self.sent.saturating_add(chunk.len() as u64),
            None if self.sent == self.size => {
                if let Some(release) = self.release.take() {
                    release();
                }
            }
            Some(Err(_)) | None => {}
        }
        std::task::Poll::Ready(next)
    }
}

async fn upload(
    State(store): State<Arc<Transfers>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> axum::response::Response {
    let ticket =
        credential(&headers).and_then(|credential| store.take_ticket(&id, credential, true));
    let id = match ticket {
        Ok(Ticketed { id, .. }) => id,
        Err(why) => return unavailable(&why),
    };
    let receiving = Receiving {
        store: Arc::clone(&store),
        id,
    };
    let mut reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    let response = match tokio::time::timeout(
        receiving.store.settings.timeout,
        receiving.store.receive(&receiving.id, &mut reader),
    )
    .await
    {
        Ok(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(why)) => {
            tracing::warn!(%why, "an uploaded file could not be stored");
            (StatusCode::BAD_REQUEST, format!("{why}\n")).into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            format!(
                "The upload did not finish within {} seconds.\n",
                receiving.store.settings.timeout.as_secs()
            ),
        )
            .into_response(),
    };
    drop(receiving);
    store.sweep().await;
    response
}

fn token() -> String {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::http::Request;
    use ssh_core::clock::TestClock;
    use tokio_util::io::ReaderStream;
    use tower::ServiceExt as _;

    fn owner(name: &str) -> PrincipalId {
        PrincipalId::parse(name).unwrap()
    }
    fn plane() -> Arc<Transfers> {
        Arc::new(Transfers::new(Arc::new(TestClock::at(1000)), "https://ssh.example").unwrap())
    }
    fn request(descriptor: &Descriptor, body: Body) -> Request<Body> {
        let url = url::Url::parse(&descriptor.url).unwrap();
        Request::builder()
            .method(descriptor.method)
            .uri(url.path())
            .header(HEADER, descriptor.headers.get(HEADER).unwrap())
            .body(body)
            .unwrap()
    }

    #[tokio::test]
    async fn delivery_forwards_the_original_chunk() {
        let chunk = axum::body::Bytes::from_static(b"binary\0\xff");
        let original = chunk.clone();
        let delivery = Delivery {
            bytes: Box::pin(futures_util::stream::iter([Ok(chunk)])),
            size: original.len() as u64,
            sent: 0,
            release: None,
        };
        let mut body = Body::from_stream(delivery).into_data_stream();
        let delivered = body.try_next().await.unwrap().unwrap();
        assert_eq!(delivered.as_ptr(), original.as_ptr());
        assert_eq!(delivered, original);
    }

    async fn streamed_http_roundtrip(size: u64) {
        use tokio::io::AsyncReadExt as _;
        let store = plane();
        let caller = owner("large-file");
        let upload = store
            .authorize_upload(
                &caller,
                UploadParams {
                    size: Some(size),
                    ..UploadParams::default()
                },
            )
            .await
            .unwrap();
        let source =
            ReaderStream::with_capacity(tokio::io::repeat(173).take(size), crate::disk::CHUNK);
        let response = routes(Arc::clone(&store))
            .oneshot(request(&upload.upload, Body::from_stream(source)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let download = store.authorize_download(&caller, &upload.file.uri).unwrap();
        assert_eq!(download.file.size, Some(size));
        let response = routes(Arc::clone(&store))
            .oneshot(request(&download.download, Body::empty()))
            .await
            .unwrap();
        let mut reader = StreamReader::new(
            response
                .into_body()
                .into_data_stream()
                .map_err(std::io::Error::other),
        );
        let mut buffer = vec![0; crate::disk::CHUNK];
        let mut seen = 0_u64;
        let mut digest = Sha256::new();
        loop {
            let count = reader.read(&mut buffer).await.unwrap();
            if count == 0 {
                break;
            }
            let bytes = buffer.get(..count).unwrap();
            assert!(bytes.iter().all(|byte| *byte == 173));
            digest.update(bytes);
            seen = seen.checked_add(count as u64).unwrap();
        }
        assert_eq!(seen, size);
        assert_eq!(
            download.file.digest.unwrap().value,
            URL_SAFE_NO_PAD.encode(digest.finalize())
        );
    }

    #[tokio::test]
    async fn http_streams_files_larger_than_the_old_memory_limit() {
        streamed_http_roundtrip(17 * 1024 * 1024).await;
    }

    #[tokio::test]
    #[ignore = "writes and reads 2 GB of temporary storage; run explicitly for large-file validation"]
    async fn two_gigabyte_http_roundtrip() {
        streamed_http_roundtrip(TransferSettings::default().max_bytes).await;
    }

    #[tokio::test]
    async fn unknown_length_uploads_enforce_the_configured_limit_and_release_failed_reservations() {
        let store = Arc::new(
            Transfers::configured(
                Arc::new(TestClock::at(1000)),
                "https://ssh.example",
                TransferSettings {
                    max_bytes: 8,
                    ..TransferSettings::default()
                },
            )
            .unwrap(),
        );
        let caller = owner("caller");
        for (bytes, status) in [
            ("12345678", StatusCode::NO_CONTENT),
            ("123456789", StatusCode::BAD_REQUEST),
        ] {
            let upload = store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .unwrap();
            let response = routes(Arc::clone(&store))
                .oneshot(request(&upload.upload, Body::from(bytes)))
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
        assert_eq!(store.items.lock().unwrap().len(), 1);
        let upload = store
            .authorize_upload(&caller, UploadParams::default())
            .await
            .unwrap();
        let failed = futures_util::stream::iter([Err::<axum::body::Bytes, _>(
            std::io::Error::other("disconnected"),
        )]);
        let response = routes(Arc::clone(&store))
            .oneshot(request(&upload.upload, Body::from_stream(failed)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(store.items.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn stalled_uploads_release_their_reservations_at_the_configured_deadline() {
        let store = Arc::new(
            Transfers::configured(
                Arc::new(TestClock::at(1000)),
                "https://ssh.example",
                TransferSettings {
                    timeout: std::time::Duration::from_millis(10),
                    ..TransferSettings::default()
                },
            )
            .unwrap(),
        );
        let upload = store
            .authorize_upload(&owner("caller"), UploadParams::default())
            .await
            .unwrap();
        let stalled = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        let response = routes(Arc::clone(&store))
            .oneshot(request(&upload.upload, Body::from_stream(stalled)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        store.sweep().await;
        assert!(store.items.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn bytes_cross_the_http_adapter_with_integrity_and_single_use_tickets() {
        let store = plane();
        let caller = owner("caller");
        let bytes = vec![0, 255, 254, 1, 10];
        let upload = store
            .authorize_upload(
                &caller,
                UploadParams {
                    size: Some(bytes.len() as u64),
                    digest: Some(FileDigest {
                        algorithm: "sha-256".to_owned(),
                        value: URL_SAFE_NO_PAD.encode(hash(&bytes)),
                    }),
                    ..UploadParams::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(upload.upload.transport, "http");
        assert!(store.input(&caller, &upload.file.uri).await.is_err());
        assert_eq!(
            routes(Arc::clone(&store))
                .oneshot(request(&upload.upload, Body::from(bytes.clone())))
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            routes(Arc::clone(&store))
                .oneshot(request(&upload.upload, Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(
            store
                .input(&owner("other"), &upload.file.uri)
                .await
                .is_err()
        );
        assert_eq!(
            store
                .input(&caller, &upload.file.uri)
                .await
                .unwrap()
                .identity()
                .bytes,
            bytes.len() as u64
        );
        let download = store.authorize_download(&caller, &upload.file.uri).unwrap();
        assert_eq!(download.sensitivity, "secret");
        assert_eq!(download.file.size, Some(bytes.len() as u64));
        let response = routes(Arc::clone(&store))
            .oneshot(request(&download.download, Body::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap()
                .as_ref(),
            bytes.as_slice()
        );
        assert_eq!(
            routes(Arc::clone(&store))
                .oneshot(request(&download.download, Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(
            store.authorize_download(&caller, &upload.file.uri).is_ok(),
            "fetching an upload reference does not withdraw it before placement"
        );
        assert!(store.input(&caller, &upload.file.uri).await.is_ok());
    }

    #[tokio::test]
    async fn corrupt_uploads_never_become_tool_inputs() {
        let store = plane();
        let caller = owner("caller");
        let upload = store
            .authorize_upload(
                &caller,
                UploadParams {
                    size: Some(4),
                    ..UploadParams::default()
                },
            )
            .await
            .unwrap();
        let response = routes(Arc::clone(&store))
            .oneshot(request(&upload.upload, Body::from("bad")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(store.input(&caller, &upload.file.uri).await.is_err());
        assert!(
            store.items.lock().unwrap().is_empty(),
            "failed upload releases its reservation"
        );
        let upload = store
            .authorize_upload(
                &caller,
                UploadParams {
                    digest: Some(FileDigest {
                        algorithm: "sha-256".to_owned(),
                        value: URL_SAFE_NO_PAD.encode(hash(b"good")),
                    }),
                    ..UploadParams::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            routes(Arc::clone(&store))
                .oneshot(request(&upload.upload, Body::from("evil")))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(store.input(&caller, &upload.file.uri).await.is_err());
    }

    #[tokio::test]
    async fn pending_transfers_reserve_capacity_and_cancelled_downloads_release_it() {
        let store = plane();
        let caller = owner("caller");
        let mut sinks = Vec::new();
        for _ in 0..OWNER_ITEMS {
            sinks.push(store.file_destination(&caller, None, false).await.unwrap());
        }
        assert!(matches!(
            store.file_destination(&caller, None, false).await,
            Err(TransferError::Capacity { .. })
        ));
        drop(sinks);
        assert!(store.items.lock().unwrap().is_empty());
        for group in 0..4 {
            let caller = owner(&format!("caller-{group}"));
            for _ in 0..OWNER_ITEMS {
                store
                    .authorize_upload(&caller, UploadParams::default())
                    .await
                    .unwrap();
            }
        }
        assert!(matches!(
            store
                .authorize_upload(&owner("another"), UploadParams::default())
                .await,
            Err(TransferError::Capacity { .. })
        ));
    }

    #[tokio::test]
    async fn configured_slots_and_lifetime_apply_and_are_named_when_reached() {
        let clock = Arc::new(TestClock::at(1000));
        let store = Transfers::configured(
            clock.clone(),
            "https://ssh.example",
            TransferSettings {
                reference_life: 7_000,
                slots: 3,
                slots_per_principal: 2,
                ..TransferSettings::default()
            },
        )
        .unwrap();
        let reserve = async |name: &str| {
            store
                .authorize_upload(&owner(name), UploadParams::default())
                .await
                .map(|upload| upload.file.uri)
                .map_err(|error| error.to_string())
        };
        let first = reserve("caller").await.unwrap();
        reserve("caller").await.unwrap();
        let refused = reserve("caller").await.unwrap_err();
        assert!(refused.contains("all 2 file slots for one caller"));
        assert!(refused.contains("after 7 seconds"));
        reserve("second").await.unwrap();
        let refused = reserve("third").await.unwrap_err();
        assert!(refused.contains("all 3 file slots for the whole service"));

        clock.advance(7_000);
        let gone = store.input(&owner("caller"), &first).await.err().unwrap();
        assert!(gone.to_string().contains("expire 7 seconds"), "{gone}");
        assert!(reserve("caller").await.is_ok());
    }

    /// The store is a transfer buffer: a reference whose upload reached its
    /// target gives its slot back at once instead of holding it for the rest
    /// of its window. An upload that did not succeed keeps its reference for a
    /// retry.
    #[tokio::test]
    async fn a_successful_upload_returns_its_slot_before_the_window_ends() {
        let store = plane();
        let caller = owner("caller");
        let mut uris = Vec::new();
        for _ in 0..OWNER_ITEMS {
            let upload = store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .unwrap();
            let response = routes(Arc::clone(&store))
                .oneshot(request(&upload.upload, Body::from("piece")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            uris.push(upload.file.uri);
        }
        assert!(matches!(
            store
                .authorize_upload(&caller, UploadParams::default())
                .await,
            Err(TransferError::Capacity { .. })
        ));
        let first = uris.first().unwrap();
        drop(store.input(&caller, first).await.unwrap());
        assert!(
            store.input(&caller, first).await.is_ok(),
            "an upload that did not succeed keeps its reference for a retry"
        );
        let concurrent = store.input(&caller, first).await.unwrap();
        store.input(&caller, first).await.unwrap().succeeded();
        assert!(store.input(&caller, first).await.is_err());
        assert!(store.authorize_download(&caller, first).is_err());
        assert!(
            matches!(
                store
                    .authorize_upload(&caller, UploadParams::default())
                    .await,
                Err(TransferError::Capacity { .. })
            ),
            "bytes another upload is still reading stay charged"
        );
        drop(concurrent);
        assert!(
            store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .is_ok()
        );
    }

    /// Downloads can be placed on another target, but they are still owed to
    /// their caller, so that does not withdraw them.
    #[tokio::test]
    async fn placing_a_download_elsewhere_keeps_it_for_its_caller() {
        let store = plane();
        let caller = owner("caller");
        let sink = store.file_destination(&caller, None, false).await.unwrap();
        let file = sink
            .receive(&mut std::io::Cursor::new(b"downloaded"))
            .await
            .unwrap();
        store.input(&caller, &file.uri).await.unwrap().succeeded();
        assert!(store.authorize_download(&caller, &file.uri).is_ok());
    }

    /// A download that its caller has fetched in full gives its slot back at
    /// once instead of holding it for the rest of its window.
    /// A fetch that ends early keeps the reference for a retry.
    #[tokio::test]
    async fn a_fully_fetched_download_returns_its_slot_before_the_window_ends() {
        use futures_util::StreamExt as _;
        let store = plane();
        let caller = owner("caller");
        let size = crate::disk::CHUNK + 1;
        let mut sinks = Vec::new();
        let mut uris = Vec::new();
        for _ in 0..OWNER_ITEMS {
            let sink = store.file_destination(&caller, None, false).await.unwrap();
            let file = sink
                .receive(&mut std::io::Cursor::new(vec![7; size]))
                .await
                .unwrap();
            sinks.push(sink);
            uris.push(file.uri);
        }
        assert!(matches!(
            store.file_destination(&caller, None, false).await,
            Err(TransferError::Capacity { .. })
        ));
        let first = uris.first().unwrap();

        let interrupted = store.authorize_download(&caller, first).unwrap();
        let response = routes(Arc::clone(&store))
            .oneshot(request(&interrupted.download, Body::empty()))
            .await
            .unwrap();
        let mut body = response.into_body().into_data_stream();
        let partial = body.next().await.unwrap().unwrap().len();
        assert!(partial > 0 && partial < size);
        drop(body);
        assert!(
            matches!(
                store.file_destination(&caller, None, false).await,
                Err(TransferError::Capacity { .. })
            ),
            "a fetch that ended early keeps its slot"
        );

        let retried = store
            .authorize_download(&caller, first)
            .expect("an interrupted fetch can obtain a new ticket for the same immutable file");
        let response = routes(Arc::clone(&store))
            .oneshot(request(&retried.download, Body::empty()))
            .await
            .unwrap();
        assert_eq!(
            axum::body::to_bytes(response.into_body(), size + 1)
                .await
                .unwrap()
                .len(),
            size
        );
        assert!(store.authorize_download(&caller, first).is_err());
        assert!(store.input(&caller, first).await.is_err());
        assert!(
            store.file_destination(&caller, None, false).await.is_ok(),
            "a complete fetch frees its slot for the next transfer"
        );
        drop(sinks);
    }

    #[tokio::test]
    async fn receiving_uploads_remain_charged_after_reference_expiry() {
        let clock = Arc::new(TestClock::at(1000));
        let store = Arc::new(Transfers::new(clock.clone(), "https://ssh.example").unwrap());
        let caller = owner("caller");
        let upload = store
            .authorize_upload(&caller, UploadParams::default())
            .await
            .unwrap();
        clock.advance(TTL.saturating_sub(1));
        let id = url::Url::parse(&upload.upload.url)
            .unwrap()
            .path_segments()
            .unwrap()
            .next_back()
            .unwrap()
            .to_owned();
        let ticketed = store
            .take_ticket(&id, upload.upload.headers.get(HEADER).unwrap(), true)
            .unwrap();
        let receiving = Receiving {
            store: Arc::clone(&store),
            id: ticketed.id,
        };
        clock.advance(1);
        store.sweep().await;
        assert_eq!(store.items.lock().unwrap().len(), 1);
        for _ in 1..OWNER_ITEMS {
            store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .unwrap();
        }
        assert!(matches!(
            store
                .authorize_upload(&caller, UploadParams::default())
                .await,
            Err(TransferError::Capacity { .. })
        ));
        store
            .receive(&receiving.id, &mut std::io::Cursor::new(b"completed"))
            .await
            .unwrap();
        assert!(
            store.input(&caller, &upload.file.uri).await.is_ok(),
            "completion starts a fresh delivery window"
        );
        clock.advance(TTL);
        store.sweep().await;
        drop(receiving);
        assert!(
            store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn cancelled_publication_keeps_the_output_for_tracked_cleanup() {
        let root = std::env::temp_dir().join(format!("ssh-publication-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let store = Transfers::local(Arc::new(TestClock::at(1000)), &root).unwrap();
        let id = store
            .reserve(&owner("local"), UploadParams::default(), false, false)
            .await
            .unwrap();
        let disk = crate::disk::allocate(Arc::clone(&store.staging), None, true)
            .await
            .unwrap();
        let snapshot =
            crate::disk::receive(Arc::clone(&disk), &mut std::io::Cursor::new(b"output"), 100)
                .await
                .unwrap();
        {
            let mut items = store.items.lock().unwrap();
            let item = items.get_mut(&id).unwrap();
            item.content = Content::Receiving;
            item.active = Some(disk);
        }
        store.abandon(&id);
        let local_file = store
            .local
            .as_ref()
            .unwrap()
            .publish(&id, &snapshot)
            .unwrap();
        {
            let mut items = store.items.lock().unwrap();
            let item = items.get_mut(&id).unwrap();
            let digest = FileDigest {
                algorithm: "sha-256".to_owned(),
                value: URL_SAFE_NO_PAD.encode(snapshot.digest),
            };
            assert!(
                item.complete(snapshot, digest, Some(local_file), 1000)
                    .is_err()
            );
            assert!(
                item.local_file.is_some(),
                "cancelled publication must retain its cleanup handle"
            );
        }
        store.sweep().await;
        assert!(store.items.lock().unwrap().is_empty());
        drop(store);
        std::fs::remove_dir(root).unwrap();
    }

    #[tokio::test]
    async fn local_output_copy_retains_its_reservation_until_the_source_is_released() {
        let root = std::env::temp_dir().join(format!("ssh-output-pin-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let clock = Arc::new(TestClock::at(1000));
        let store = Arc::new(Transfers::local(clock.clone(), &root).unwrap());
        let caller = owner("local");
        let sink = store.file_destination(&caller, None, false).await.unwrap();
        let file = sink
            .receive(&mut std::io::Cursor::new(b"local output"))
            .await
            .unwrap();
        let source = store.local_source(&file.uri).unwrap().unwrap();
        clock.advance(TTL);
        store.sweep().await;
        assert_eq!(store.items.lock().unwrap().len(), 1);
        let copied = store
            .local
            .as_ref()
            .unwrap()
            .read_pinned(
                &file.uri,
                Arc::clone(&store.staging),
                store.settings.max_bytes,
                Some(source),
            )
            .await
            .unwrap();
        store.sweep().await;
        assert!(store.items.lock().unwrap().is_empty());
        assert_eq!(copied.identity().bytes, 12);
        assert!(
            !url::Url::parse(&file.uri)
                .unwrap()
                .to_file_path()
                .unwrap()
                .exists()
        );
        drop((copied, sink, store));
        std::fs::remove_dir(root).unwrap();
    }

    #[tokio::test]
    async fn every_unusable_link_says_why() {
        let clock = Arc::new(TestClock::at(1000));
        let store = Arc::new(Transfers::new(clock.clone(), "https://ssh.example").unwrap());
        let caller = owner("caller");
        let authorize = async || {
            store
                .authorize_upload(&caller, UploadParams::default())
                .await
                .unwrap()
                .upload
        };
        let send = async |request: Request<Body>| {
            let response = routes(Arc::clone(&store)).oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };
        let answer = async |link: &Descriptor| send(request(link, Body::empty())).await;
        let used = authorize().await;
        assert_eq!(answer(&used).await.0, StatusCode::NO_CONTENT);
        let expired = authorize().await;
        let mut unknown = authorize().await;
        unknown.url.push('x');
        let mut wrong_header = authorize().await;
        wrong_header.headers.insert(HEADER.to_owned(), token());
        let mut no_header = request(&expired, Body::empty());
        no_header.headers_mut().clear();
        let fetch = Descriptor {
            transport: "http",
            method: "GET",
            url: expired.url.clone(),
            headers: expired.headers.clone(),
        };

        let refused = async |request: Request<Body>, why: &str| {
            let (status, told) = send(request).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert!(told.contains(why), "{told}");
        };
        let fields = |link: &Descriptor| request(link, Body::empty());
        refused(fields(&unknown), "no open link has this address").await;
        refused(fields(&used), "no open link has this address").await;
        refused(no_header, "lacks the x-mcp-transfer-credential header").await;
        refused(fields(&wrong_header), "does not hold the value issued").await;
        refused(fields(&fetch), "issued for PUT only").await;
        clock.advance(TTL);
        refused(fields(&expired), "300 seconds").await;
    }

    #[tokio::test]
    async fn a_download_that_starts_too_late_says_its_reference_expired() {
        let clock = Arc::new(TestClock::at(1000));
        let store = Arc::new(Transfers::new(clock.clone(), "https://ssh.example").unwrap());
        let sink = store
            .file_destination(&owner("caller"), None, false)
            .await
            .unwrap();
        clock.advance(TTL);
        for _ in 0..2 {
            let refused = sink
                .receive(&mut std::io::Cursor::new(b"late"))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                refused.contains("expired before the transfer started")
                    && refused.contains("300 seconds"),
                "{refused}"
            );
            store.sweep().await;
        }
    }

    #[tokio::test]
    async fn expired_files_in_use_still_count_against_disk_capacity() {
        let clock = Arc::new(TestClock::at(1000));
        let store = Arc::new(Transfers::new(clock.clone(), "https://ssh.example").unwrap());
        let caller = owner("caller");
        let sink = store.file_destination(&caller, None, false).await.unwrap();
        let file = sink
            .receive(&mut std::io::Cursor::new(vec![1, 2, 3]))
            .await
            .unwrap();
        let input = store.input(&caller, &file.uri).await.unwrap();
        clock.advance(TTL);
        store.sweep().await;
        assert_eq!(store.items.lock().unwrap().len(), 1);
        assert!(store.input(&caller, &file.uri).await.is_err());
        drop(input);
        store.sweep().await;
        assert!(store.items.lock().unwrap().is_empty());
    }
}
