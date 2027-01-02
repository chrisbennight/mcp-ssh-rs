//! S3 byte transport. Only the server chooses storage keys and endpoints.
use super::*;
use crate::settings::SettingsError;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use schemars::JsonSchema;
use std::time::Duration;

pub(crate) const PREFIX: &str = "ssh-s3:";
const GRANT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub struct Storage {
    bucket: Bucket,
    signer: Bucket,
    prefix: String,
    credentials: Credentials,
    client: reqwest::Client,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrepareUpload {
    pub name: String,
    pub mime_type: Option<String>,
    pub size: u64,
    /// Lowercase hexadecimal SHA-256.
    pub sha256: String,
}

#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub uri: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareDownload {
    pub file: Reference,
}

#[derive(Serialize, JsonSchema)]
pub struct Signed {
    method: &'static str,
    url: String,
    headers: HashMap<String, String>,
    expires_in_seconds: u64,
}

#[derive(Serialize, JsonSchema)]
pub struct PreparedUpload {
    pub file: File,
    pub upload: Signed,
}

#[derive(Serialize, JsonSchema)]
pub struct PreparedDownload {
    pub file: File,
    pub download: Signed,
}

impl Storage {
    pub(crate) fn configure<F>(
        lookup: &F,
        timeout: Duration,
    ) -> Result<Option<Arc<Self>>, SettingsError>
    where
        F: Fn(&'static str) -> Result<String, std::env::VarError>,
    {
        use crate::settings::{optional_base_url, required, unusable};
        const ENDPOINT: &str = "MCP_SSH_S3_ENDPOINT";
        const BUCKET: &str = "MCP_SSH_S3_BUCKET";
        const REGION: &str = "MCP_SSH_S3_REGION";
        const PREFIX: &str = "MCP_SSH_S3_PREFIX";
        let Some(endpoint) = optional_base_url(lookup, ENDPOINT)? else {
            return Ok(None);
        };
        let component = |s: &str| {
            !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        };
        let bucket = required(lookup, BUCKET)?;
        let region = required(lookup, REGION)?;
        let prefix = required(lookup, PREFIX)?;
        for (var, value, usable) in [
            (BUCKET, &bucket, component(&bucket)),
            (REGION, &region, component(&region)),
            (PREFIX, &prefix, prefix.split('/').all(component)),
        ] {
            if !usable {
                return Err(unusable(
                    var,
                    &format!(
                        "{value:?} may hold only letters, digits, '.', '_' and '-', and '/' between parts of the prefix"
                    ),
                ));
            }
        }
        let build = |url: url::Url| {
            Bucket::new(url, UrlStyle::Path, bucket.clone(), region.clone())
                .map_err(|error| unusable(ENDPOINT, &error))
        };
        Ok(Some(Arc::new(Self {
            signer: build(
                optional_base_url(lookup, "MCP_SSH_S3_SIGNING_ENDPOINT")?
                    .unwrap_or_else(|| endpoint.clone()),
            )?,
            bucket: build(endpoint)?,
            prefix,
            credentials: Credentials::new(
                required(lookup, "MCP_SSH_S3_ACCESS_KEY_ID")?,
                required(lookup, "MCP_SSH_S3_SECRET_ACCESS_KEY")?,
            ),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|error| {
                    unusable(ENDPOINT, &format!("{:#}", anyhow::Error::from(error)))
                })?,
        })))
    }

    fn key(&self, direction: &str, id: &str) -> String {
        format!("{}/{direction}/{id}", self.prefix)
    }

    async fn publish(&self, key: &str, bytes: &Arc<Snapshot>) -> Result<(), TransferError> {
        let url = self
            .bucket
            .put_object(Some(&self.credentials), key)
            .sign(GRANT);
        let body = reqwest::Body::wrap_stream(bytes.chunks());
        let response = self
            .client
            .put(url)
            .header("content-length", bytes.size)
            .body(body)
            .send()
            .await
            .map_err(|error| TransferError::Storage(format!("{:#}", anyhow::Error::from(error))))?;
        if !response.status().is_success() {
            return Err(refused(response).await);
        }
        Ok(())
    }
}

/// What storage answered, whole, and at which address.
async fn refused(response: reqwest::Response) -> TransferError {
    let status = response.status();
    let url = response.url().clone();
    TransferError::Storage(match response.text().await {
        Ok(answer) => format!("{url} answered HTTP {status}: {answer}"),
        Err(error) => format!(
            "{url} answered HTTP {status}, then {:#}",
            anyhow::Error::from(error)
        ),
    })
}

fn file_digest(hash: &str) -> Result<FileDigest, TransferError> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(TransferError::Integrity(format!(
            "{hash:?} is not 64 lowercase hexadecimal digits"
        )));
    }
    let invalid =
        |error: &dyn std::fmt::Display| TransferError::Integrity(format!("{hash:?}: {error}"));
    let mut digest = [0u8; 32];
    for (byte, pair) in digest.iter_mut().zip(hash.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|error| invalid(&error))?,
            16,
        )
        .map_err(|error| invalid(&error))?;
    }
    Ok(FileDigest {
        algorithm: "sha-256".into(),
        value: URL_SAFE_NO_PAD.encode(digest),
    })
}

impl Transfers {
    pub(crate) async fn prepare_upload(
        &self,
        owner: &PrincipalId,
        params: PrepareUpload,
    ) -> Result<PreparedUpload, TransferError> {
        let storage = self.s3.as_ref().ok_or_else(no_object_storage)?;
        let hash = params.sha256;
        let id = self
            .reserve(
                owner,
                UploadParams {
                    name: Some(params.name),
                    mime_type: params.mime_type,
                    size: Some(params.size),
                    digest: Some(file_digest(&hash)?),
                    ..Default::default()
                },
                true,
                true,
            )
            .await?;
        let key = storage.key("inputs", &id);
        let mut put = storage.signer.put_object(Some(&storage.credentials), &key);
        let size = params.size.to_string();
        let binary = "application/octet-stream";
        put.headers_mut().insert("content-length", size.as_str());
        put.headers_mut().insert("content-type", binary);
        let url = put.sign(GRANT).to_string();
        Ok(PreparedUpload {
            file: File {
                uri: format!("{PREFIX}{id}"),
                size: params.size,
                sha256: hash,
            },
            upload: Signed {
                method: "PUT",
                url,
                headers: HashMap::from([
                    ("content-length".into(), size),
                    ("content-type".into(), binary.into()),
                ]),
                expires_in_seconds: GRANT.as_secs(),
            },
        })
    }

    pub(crate) async fn s3_input(
        self: &Arc<Self>,
        owner: &PrincipalId,
        file: File,
    ) -> Result<ssh_core::transfer::PreparedUpload, TransferError> {
        let storage = self.s3.as_ref().ok_or_else(no_object_storage)?;
        let id = file
            .uri
            .strip_prefix(PREFIX)
            .ok_or_else(|| not_a_reference(&file.uri))?;
        let claimed = {
            let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
            let item = self.owned(&mut items, owner, &file.uri)?;
            if !item.upload {
                return Err(TransferError::Unknown(
                    "it was issued for a download, not an upload".to_owned(),
                ));
            }
            if item.reference.size != Some(file.size) {
                return Err(TransferError::Unknown(format!(
                    "it was issued for {:?} bytes, not {}",
                    item.reference.size, file.size
                )));
            }
            if item.reference.digest.as_ref() != Some(&file_digest(&file.sha256)?) {
                return Err(TransferError::Integrity(format!(
                    "the reference was issued for another digest than {}",
                    file.sha256
                )));
            }
            match item.content {
                Content::Pending => {
                    item.content = Content::Receiving;
                    true
                }
                Content::Ready(_) => false,
                Content::Receiving => return Err(item.content.not_ready()),
            }
        };
        // A review retry uses the stored immutable bytes even if the PUT is still valid.
        if claimed {
            let _guard = Receiving {
                store: Arc::clone(self),
                id: id.to_owned(),
            };
            let key = storage.key("inputs", id);
            let url = storage
                .bucket
                .get_object(Some(&storage.credentials), &key)
                .sign(GRANT);
            let response = storage.client.get(url).send().await.map_err(|error| {
                TransferError::Storage(format!("{:#}", anyhow::Error::from(error)))
            })?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(refused(response).await);
            }
            let mut reader = StreamReader::new(response.bytes_stream().map_err(|error| {
                std::io::Error::other(format!("{:#}", anyhow::Error::from(error)))
            }));
            self.receive(id, &mut reader)
                .await
                .map_err(TransferError::Staging)?;
        }
        self.input(owner, &file.uri).await
    }

    pub(crate) async fn prepare_download(
        &self,
        owner: &PrincipalId,
        params: PrepareDownload,
    ) -> Result<PreparedDownload, TransferError> {
        let storage = self.s3.as_ref().ok_or_else(no_object_storage)?;
        let uri = params.file.uri;
        let id = uri
            .strip_prefix(PREFIX)
            .ok_or_else(|| not_a_reference(&uri))?;
        let (snapshot, published) = {
            let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
            let item = self.owned(&mut items, owner, &uri)?;
            let Content::Ready(bytes) = &item.content else {
                return Err(item.content.not_ready());
            };
            if item.upload {
                return Err(TransferError::Unknown(
                    "it was issued for an upload, not a download".to_owned(),
                ));
            }
            (Arc::clone(bytes), Arc::clone(&item.published))
        };
        let key = storage.key("outputs", id);
        published
            .get_or_try_init(|| async {
                storage.publish(&key, &snapshot).await?;
                // Only first publication starts a delivery window. An active
                // snapshot stays charged even if its original window elapsed.
                let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
                let item = items.get_mut(id).ok_or_else(|| self.gone())?;
                if item.withdrawn
                    || item.cleaning
                    || item.owner != *owner
                    || !Arc::ptr_eq(&item.published, &published)
                {
                    return Err(self.gone());
                }
                item.created = self.clock.now();
                Ok::<_, TransferError>(())
            })
            .await?;
        let mut items = self.items.lock().unwrap_or_else(|error| error.into_inner());
        self.owned(&mut items, owner, &uri)?;
        let url = storage
            .signer
            .get_object(Some(&storage.credentials), &key)
            .sign(GRANT);
        let identity = snapshot.identity(uri);
        Ok(PreparedDownload {
            file: File {
                uri: identity.uri,
                size: identity.bytes,
                sha256: identity.sha256,
            },
            download: Signed {
                method: "GET",
                url: url.to_string(),
                headers: HashMap::new(),
                expires_in_seconds: GRANT.as_secs(),
            },
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::{body::Bytes, routing::put};
    use ssh_core::clock::TestClock;

    #[test]
    fn storage_addresses_may_use_http_or_https() {
        for scheme in ["http", "https"] {
            let configured = Storage::configure(
                &|key| match key {
                    "MCP_SSH_S3_ENDPOINT" => Ok(format!("{scheme}://storage.example:9000")),
                    "MCP_SSH_S3_SIGNING_ENDPOINT" => Ok(format!("{scheme}://files.example")),
                    _ => Ok("fixture".into()),
                },
                Duration::from_secs(10),
            );
            assert!(configured.unwrap().is_some(), "{scheme}");
        }
    }

    #[tokio::test]
    async fn only_ordinary_owned_snapshots_cross_s3() {
        type Objects = Arc<Mutex<HashMap<String, Bytes>>>;
        let objects = Objects::default();
        let clock = Arc::new(TestClock::at(0));
        let publication_clock = clock.clone();
        let routes = Router::new()
            .route(
                "/{*key}",
                put(
                    move |State(objects): State<Objects>, Path(key): Path<String>, body: Bytes| {
                        if key.contains("/outputs/") {
                            publication_clock.advance(TTL);
                        }
                        async move {
                            objects.lock().unwrap().insert(key, body);
                        }
                    },
                )
                .get(
                    |State(objects): State<Objects>, Path(key): Path<String>| async move {
                        objects
                            .lock()
                            .unwrap()
                            .get(&key)
                            .cloned()
                            .ok_or(StatusCode::NOT_FOUND)
                    },
                ),
            )
            .with_state(Arc::clone(&objects));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let store = Transfers::new(clock.clone(), "https://ssh.example").unwrap();
        let catalog = |store: &Transfers| crate::tools::catalog_with_files(Some(store)).tools;
        assert!(
            !catalog(&store)
                .iter()
                .any(|tool| tool.name == "prepare_upload")
        );
        let storage = Storage::configure(
            &|key| match key {
                "MCP_SSH_S3_ENDPOINT" => Ok(endpoint.clone()),
                "MCP_SSH_S3_SIGNING_ENDPOINT" => Err(std::env::VarError::NotPresent),
                _ => Ok("fixture".into()),
            },
            Duration::from_secs(10),
        )
        .unwrap();
        let store = Arc::new(store.with_s3(storage));
        let tools = catalog(&store);
        for name in ["prepare_upload", "prepare_download"] {
            assert!(tools.iter().any(|tool| tool.name == name));
        }
        let native = tools.iter().find(|tool| tool.name == "ssh_upload").unwrap();
        let schema = serde_json::to_value(&native.input_schema).unwrap();
        assert_eq!(
            schema
                .pointer("/properties/source/x-mcp-file/maxSize")
                .unwrap(),
            store.max_bytes()
        );
        let owner = PrincipalId::parse("caller").unwrap();
        let other = PrincipalId::parse("other").unwrap();
        let bytes = vec![42u8; crate::disk::CHUNK.saturating_add(1)];
        let identity = ssh_core::transfer::identity(String::new(), &bytes);
        let params = || PrepareUpload {
            name: "fixture.bin".into(),
            size: identity.bytes,
            sha256: identity.sha256.clone(),
            mime_type: None,
        };
        let http = reqwest::Client::new();
        let put = async |grant: &Signed, data: Vec<u8>| {
            let mut request = http.put(&grant.url);
            for (key, value) in &grant.headers {
                request = request.header(key, value);
            }
            assert!(
                request
                    .body(data)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            );
        };
        let missing = store.prepare_upload(&owner, params()).await.unwrap();
        let object = missing.upload.url.split('?').next().unwrap().to_owned();
        let told = store
            .s3_input(&owner, missing.file)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(told.contains(&object), "{told}");
        assert!(told.contains("HTTP 404"), "{told}");

        let invalid = store.prepare_upload(&owner, params()).await.unwrap();
        put(&invalid.upload, vec![1; bytes.len()]).await;
        assert!(store.s3_input(&owner, invalid.file).await.is_err());

        let prepared = store.prepare_upload(&owner, params()).await.unwrap();
        put(&prepared.upload, bytes.clone()).await;
        assert!(store.s3_input(&other, prepared.file.clone()).await.is_err());
        let input = store.s3_input(&owner, prepared.file.clone()).await.unwrap();
        assert_eq!(input.identity().sha256, identity.sha256);
        drop(input);
        put(&prepared.upload, vec![2; bytes.len()]).await;
        let reviewed = store.s3_input(&owner, prepared.file.clone()).await.unwrap();
        assert_eq!(reviewed.succeeded().sha256, identity.sha256);
        assert!(store.s3_input(&owner, prepared.file).await.is_err());

        let request = |uri: String| PrepareDownload {
            file: Reference {
                uri,
                name: None,
                mime_type: None,
                size: None,
                digest: None,
            },
        };
        let protected = store
            .file_destination(&owner, None, false)
            .await
            .unwrap()
            .receive(&mut std::io::Cursor::new(b"output"))
            .await
            .unwrap();
        let forged = protected.uri.replace(URI_PREFIX, PREFIX);
        assert!(
            store
                .prepare_download(&owner, request(forged))
                .await
                .is_err()
        );
        assert!(
            store
                .prepare_download(&owner, request(protected.uri))
                .await
                .is_err()
        );

        let published = store
            .file_destination(&owner, None, true)
            .await
            .unwrap()
            .receive(&mut std::io::Cursor::new(&bytes))
            .await
            .unwrap();
        assert!(
            store
                .prepare_download(&other, request(published.uri.clone()))
                .await
                .is_err()
        );
        let bastion = ssh_core::mediate::Bastion::new(
            clock.clone(),
            ssh_core::registry::Registry::from_json("{}").unwrap(),
            ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged),
            crate::tests::NoCredentials,
            crate::settings::bounds(),
        );
        let caller = crate::mcp::AuthenticatedPrincipal::new(owner.clone());
        let mut file = serde_json::to_value(crate::tools::download_reference(&published)).unwrap();
        for _ in 0..2 {
            let params = rmcp::model::CallToolRequestParams::new("prepare_download")
                .with_arguments(
                    serde_json::json!({"file":file})
                        .as_object()
                        .unwrap()
                        .clone(),
                );
            let result = crate::tools::dispatch_with_files(
                Some(&store),
                &bastion,
                &crate::notify::Silence,
                None,
                &caller,
                params,
            )
            .await
            .unwrap();
            assert!(
                !serde_json::to_string(&result.content)
                    .unwrap()
                    .contains("X-Amz-Signature")
            );
            let value = result.structured_content.unwrap();
            file = value.get("file").unwrap().clone();
            assert_eq!(file.get("sha256").unwrap(), &identity.sha256);
            assert_eq!(file.get("size").unwrap(), identity.bytes);
            let response = http
                .get(value.pointer("/download/url").unwrap().as_str().unwrap())
                .send()
                .await
                .unwrap();
            assert_eq!(response.bytes().await.unwrap(), bytes);
            clock.advance(TTL / 2);
        }
        assert!(
            store
                .prepare_download(&owner, request(published.uri))
                .await
                .is_err()
        );
        task.abort();
    }
}
