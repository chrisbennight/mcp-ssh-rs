//! Transport and output configuration validated before serving requests.

use std::env::VarError;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Http,
    Stdio,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sink {
    Stdout,
    Stderr,
    File(PathBuf),
}

impl Sink {
    fn parse(value: &str, var: &'static str) -> Result<Self, ProcessError> {
        match value {
            "stdout" => Ok(Self::Stdout),
            "stderr" => Ok(Self::Stderr),
            _ => value
                .strip_prefix("file:")
                .filter(|path| !path.is_empty())
                .map(|path| Self::File(PathBuf::from(path)))
                .ok_or_else(|| ProcessError::Invalid {
                    var,
                    value: value.to_owned(),
                }),
        }
    }

    fn open(&self) -> io::Result<(Box<dyn Write + Send>, Option<Metadata>)> {
        match self {
            Self::Stdout => Ok((Box::new(io::stdout()), None)),
            Self::Stderr => Ok((Box::new(io::stderr()), None)),
            Self::File(path) => {
                match std::fs::metadata(path) {
                    Ok(metadata) if !metadata.is_file() => {
                        return Err(io::Error::other(
                            "output destination must be a regular file",
                        ));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                let mut options = OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let file = options.open(path)?;
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(io::Error::other(
                        "output destination must be a regular file",
                    ));
                }
                Ok((Box::new(file), Some(metadata)))
            }
        }
    }
}

/// Ends the line an audit file was left on before writing anything after it.
///
/// Part of the first write rather than of opening, so that an output which
/// cannot take it yet refuses that write and is tried again on the next.
struct OnItsOwnLine<W> {
    to: W,
    unended: bool,
}

impl<W: Write> Write for OnItsOwnLine<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.unended {
            self.to.write_all(b"\n")?;
            self.unended = false;
        }
        self.to.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

fn last_byte(path: &Path) -> io::Result<u8> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last[0])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOptions {
    pub transport: Transport,
    pub audit: Sink,
    pub diagnostics: Sink,
}

pub struct Outputs {
    pub audit: Box<dyn Write + Send>,
    pub diagnostics: Box<dyn Write + Send>,
}

impl ProcessOptions {
    pub const TRANSPORT_VAR: &'static str = "MCP_SSH_TRANSPORT";
    pub const AUDIT_VAR: &'static str = "MCP_SSH_AUDIT_SINK";
    pub const LOG_VAR: &'static str = "MCP_SSH_LOG_SINK";

    pub fn from_lookup<F>(lookup: &F) -> Result<Self, ProcessError>
    where
        F: Fn(&'static str) -> Result<String, VarError>,
    {
        let transport = read(lookup, Self::TRANSPORT_VAR)?;
        let transport = match transport.as_deref() {
            None | Some("http") => Transport::Http,
            Some("stdio") => Transport::Stdio,
            Some(value) => {
                return Err(ProcessError::Invalid {
                    var: Self::TRANSPORT_VAR,
                    value: value.to_owned(),
                });
            }
        };
        let audit = match read(lookup, Self::AUDIT_VAR)? {
            Some(value) => Sink::parse(&value, Self::AUDIT_VAR)?,
            None if transport == Transport::Http => Sink::Stdout,
            None => return Err(ProcessError::StdioAuditFile),
        };
        let diagnostics = read(lookup, Self::LOG_VAR)?
            .map(|value| Sink::parse(&value, Self::LOG_VAR))
            .transpose()?
            .unwrap_or(Sink::Stderr);
        if transport == Transport::Stdio {
            if !matches!(audit, Sink::File(_)) {
                return Err(ProcessError::StdioAuditFile);
            }
            if diagnostics == Sink::Stdout {
                return Err(ProcessError::ProtocolStdout);
            }
        }
        if audit == diagnostics {
            return Err(ProcessError::SharedSink);
        }
        Ok(Self {
            transport,
            audit,
            diagnostics,
        })
    }

    /// Open both required outputs before any request can be admitted.
    pub fn open_outputs(&self) -> Result<Outputs, ProcessError> {
        let (audit, audit_metadata) = self.audit.open().map_err(ProcessError::Output)?;
        let audit_bytes = audit_metadata.as_ref().map_or(0, Metadata::len);
        let (diagnostics, diagnostic_metadata) =
            self.diagnostics.open().map_err(ProcessError::Output)?;
        #[cfg(unix)]
        if let (Some(a), Some(d)) = (audit_metadata, diagnostic_metadata) {
            use std::os::unix::fs::MetadataExt as _;
            if a.dev() == d.dev() && a.ino() == d.ino() {
                return Err(ProcessError::SharedSink);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (audit_metadata, diagnostic_metadata);
            if let (Sink::File(a), Sink::File(d)) = (&self.audit, &self.diagnostics) {
                if a.canonicalize().map_err(ProcessError::Output)?
                    == d.canonicalize().map_err(ProcessError::Output)?
                {
                    return Err(ProcessError::SharedSink);
                }
            }
        }
        // A file that cannot be read may get a blank line, which is harmless.
        let unended = matches!(&self.audit, Sink::File(path)
            if audit_bytes > 0 && !matches!(last_byte(path), Ok(b'\n')));
        let audit = Box::new(OnItsOwnLine { to: audit, unended });
        Ok(Outputs { audit, diagnostics })
    }
}

fn read<F>(lookup: &F, var: &'static str) -> Result<Option<String>, ProcessError>
where
    F: Fn(&'static str) -> Result<String, VarError>,
{
    match lookup(var) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Ok(value) => Err(ProcessError::Invalid { var, value }),
        Err(VarError::NotUnicode(value)) => Err(ProcessError::Invalid {
            var,
            value: value.to_string_lossy().into_owned(),
        }),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("{var} has an unsupported value: {value:?}")]
    Invalid { var: &'static str, value: String },
    #[error("stdio requires MCP_SSH_AUDIT_SINK=file:<path>")]
    StdioAuditFile,
    #[error("stdio reserves stdout for MCP; choose stderr or a file for diagnostics")]
    ProtocolStdout,
    #[error("audit and diagnostic output must use separate destinations")]
    SharedSink,
    #[error("cannot open the configured output: {0}")]
    Output(#[source] io::Error),
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn options(values: &[(&str, &str)]) -> Result<ProcessOptions, ProcessError> {
        ProcessOptions::from_lookup(&|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(VarError::NotPresent)
        })
    }

    #[test]
    fn stdio_reserves_protocol_stdout_and_requires_audit_file() {
        assert!(matches!(
            options(&[(ProcessOptions::TRANSPORT_VAR, "stdio")]),
            Err(ProcessError::StdioAuditFile)
        ));
        for audit in ["stdout", "stderr"] {
            assert!(
                options(&[
                    (ProcessOptions::TRANSPORT_VAR, "stdio"),
                    (ProcessOptions::AUDIT_VAR, audit)
                ])
                .is_err()
            );
        }
        assert!(matches!(
            options(&[
                (ProcessOptions::TRANSPORT_VAR, "stdio"),
                (ProcessOptions::AUDIT_VAR, "file:audit.jsonl"),
                (ProcessOptions::LOG_VAR, "stdout")
            ]),
            Err(ProcessError::ProtocolStdout)
        ));
        let stdio = options(&[
            (ProcessOptions::TRANSPORT_VAR, "stdio"),
            (ProcessOptions::AUDIT_VAR, "file:audit.jsonl"),
        ])
        .unwrap();
        assert_eq!(stdio.diagnostics, Sink::Stderr);
    }

    #[test]
    fn http_sinks_are_independent_and_conflicts_are_rejected() {
        let http = options(&[]).unwrap();
        assert_eq!(http.audit, Sink::Stdout);
        assert_eq!(http.diagnostics, Sink::Stderr);
        assert!(matches!(
            options(&[(ProcessOptions::LOG_VAR, "stdout")]),
            Err(ProcessError::SharedSink)
        ));
        assert!(
            options(&[
                (ProcessOptions::AUDIT_VAR, "stderr"),
                (ProcessOptions::LOG_VAR, "stdout")
            ])
            .is_ok()
        );
        for (key, value) in [
            (ProcessOptions::TRANSPORT_VAR, "socket"),
            (ProcessOptions::AUDIT_VAR, "none"),
            (ProcessOptions::LOG_VAR, "file:"),
        ] {
            assert!(options(&[(key, value)]).is_err());
        }
    }
    #[test]
    fn opened_sinks_reject_aliases_and_unusable_destinations() {
        let directory =
            std::env::temp_dir().join(format!("mcp-ssh-output-{:x}", rand::random::<u128>()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("audit.jsonl");
        let mut options = ProcessOptions {
            transport: Transport::Stdio,
            audit: Sink::File(path.clone()),
            diagnostics: Sink::File(directory.join(".").join("audit.jsonl")),
        };
        assert!(matches!(
            options.open_outputs(),
            Err(ProcessError::SharedSink)
        ));
        let alias = directory.join("alias.jsonl");
        std::fs::hard_link(&path, &alias).unwrap();
        options.diagnostics = Sink::File(alias);
        assert!(matches!(
            options.open_outputs(),
            Err(ProcessError::SharedSink)
        ));
        options.audit = Sink::File(directory.clone());
        assert!(matches!(
            options.open_outputs(),
            Err(ProcessError::Output(_))
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Neither a fragment nor a complete record left without its line end can
    /// take the next record down with it.
    #[test]
    fn a_reopened_audit_file_starts_its_first_record_on_a_new_line() {
        let path =
            std::env::temp_dir().join(format!("mcp-ssh-reopened-{:x}", rand::random::<u128>()));
        for (left, then) in [
            (r#"{"old":"#, "{\"old\":\n{\"new\":1}\n{\"new\":2}\n"),
            (r#"{"old":1}"#, "{\"old\":1}\n{\"new\":1}\n{\"new\":2}\n"),
            ("{\"old\":1}\n", "{\"old\":1}\n{\"new\":1}\n{\"new\":2}\n"),
            ("", "{\"new\":1}\n{\"new\":2}\n"),
        ] {
            std::fs::write(&path, left).unwrap();
            let mut outputs = ProcessOptions {
                transport: Transport::Stdio,
                audit: Sink::File(path.clone()),
                diagnostics: Sink::Stderr,
            }
            .open_outputs()
            .unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), left);
            outputs.audit.write_all(b"{\"new\":1}\n").unwrap();
            outputs.audit.write_all(b"{\"new\":2}\n").unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), then);
        }
        std::fs::remove_file(path).unwrap();
    }
}
