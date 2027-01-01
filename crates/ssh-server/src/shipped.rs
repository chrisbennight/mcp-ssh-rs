//! Required audit recording, independent of diagnostic logging.
//!
//! One writer acknowledges a complete JSON line only after write and flush
//! succeed. A slow write is waited for and a failed one prevents only the
//! effect it was for: the next record is attempted as usual. A file flush does
//! not promise disk synchronization, remote collection, or retention; those
//! remain deployment responsibilities.

use std::io::{self, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

use ssh_core::audit::{Entry, NotRecorded, Records};

/// How long a write may take before operators are warned and new work is told
/// why it cannot start. The write itself is still waited for.
const STALLED_AFTER: Duration = Duration::from_secs(10);

/// How long to wait before flushing a completed record again.
const FLUSH_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// Ends a line whose record was refused partway through. No record followed by
/// this parses as JSON, however much of the record was written.
const INCOMPLETE: &[u8] = b" <incomplete audit record>\n";

struct Line {
    record: Vec<u8>,
    answered: SyncSender<io::Result<()>>,
}

/// Writes complete audit lines through one process-scoped worker.
///
/// The worker exclusively owns its sink. A caller is answered only once its
/// line is written and flushed, or can no longer become a valid record.
pub struct ToAuditOutput {
    to: SyncSender<Line>,
    stalled_after: Duration,
    stalled: AtomicBool,
}

impl ToAuditOutput {
    pub fn to<W>(sink: W) -> io::Result<Self>
    where
        W: Write + Send + 'static,
    {
        Self::to_within(sink, STALLED_AFTER)
    }

    fn to_within<W>(sink: W, stalled_after: Duration) -> io::Result<Self>
    where
        W: Write + Send + 'static,
    {
        // The ledger offers one entry at a time, so one slot never fills.
        let (to, from) = sync_channel(1);
        std::thread::Builder::new()
            .name("audit-output".to_owned())
            .spawn(move || write_lines(sink, from))?;
        Ok(Self {
            to,
            stalled_after,
            stalled: AtomicBool::new(false),
        })
    }
}

fn write_lines<W>(mut sink: W, from: Receiver<Line>)
where
    W: Write,
{
    let mut unfinished = false;
    while let Ok(line) = from.recv() {
        let _ = line
            .answered
            .send(write_line(&mut sink, &line.record, &mut unfinished));
    }
}

/// Writes one record, first ending any line an earlier failure left unfinished.
///
/// The newline goes last and alone, after everything before it was flushed. It
/// is one byte, so it is either accepted, completing the record, or refused,
/// leaving a line that is still marked incomplete before anything follows it.
/// A completed record cannot be taken back, so if the last flush fails it is
/// repeated until it succeeds, and the caller waits as for any slow write.
fn write_line(sink: &mut impl Write, record: &[u8], unfinished: &mut bool) -> io::Result<()> {
    if *unfinished {
        sink.write_all(INCOMPLETE)?;
        sink.flush()?;
        *unfinished = false;
    }
    let accepted = loop {
        match sink.write(record) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            written => break written?,
        }
    };
    *unfinished = true;
    sink.write_all(record.get(accepted..).unwrap_or_default())?;
    sink.flush()?;
    sink.write_all(b"\n")?;
    *unfinished = false;
    while let Err(why) = sink.flush() {
        tracing::error!(%why, "a written audit record could not be flushed; trying again");
        std::thread::sleep(FLUSH_AGAIN_AFTER);
    }
    Ok(())
}

impl Records for ToAuditOutput {
    fn ready(&self) -> Result<(), NotRecorded> {
        if self.stalled.load(Ordering::Acquire) {
            return Err(NotRecorded(format!(
                "the audit output has not finished an earlier record after {} seconds",
                self.stalled_after.as_secs()
            )));
        }
        Ok(())
    }

    fn wrote(&self, entry: &Entry) -> Result<(), NotRecorded> {
        let stopped = || NotRecorded("the audit writer has stopped".to_owned());
        let record = serde_json::to_vec(entry).map_err(|why| NotRecorded(why.to_string()))?;
        let (answered, answer) = sync_channel(1);
        self.to
            .send(Line { record, answered })
            .map_err(|_| stopped())?;
        let written = match answer.recv_timeout(self.stalled_after) {
            Ok(written) => written,
            Err(RecvTimeoutError::Disconnected) => return Err(stopped()),
            Err(RecvTimeoutError::Timeout) => {
                self.stalled.store(true, Ordering::Release);
                tracing::warn!("the audit output is stalled; new work is refused until it moves");
                let written = answer.recv();
                self.stalled.store(false, Ordering::Release);
                tracing::info!("the audit output is no longer stalled");
                written.map_err(|_| stopped())?
            }
        };
        written.map_err(|why| {
            tracing::error!(%why, "an audit record could not be written");
            NotRecorded(why.to_string())
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use ssh_core::audit::Ledger;
    use ssh_core::clock::TestClock;
    use ssh_core::session::{Lifetime, Purpose, Session, SessionStore};
    use ssh_core::{AccessClass, HostId, PrincipalId, RoleId};
    use std::sync::{Arc, Mutex};

    /// A sink that fails on demand, so a test can say what happens when the
    /// record cannot leave.
    struct RefusesWrite;

    impl Write for RefusesWrite {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("nowhere to write"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct RefusesFlush;

    impl Write for RefusesFlush {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("nowhere to flush"))
        }
    }

    /// Fails the first flush that follows a completed line.
    struct RefusesLastFlush {
        to: Captured,
        refused: bool,
    }

    impl Write for RefusesLastFlush {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.to.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if !self.refused && self.to.0.lock().unwrap().ends_with(b"\n") {
                self.refused = true;
                return Err(std::io::Error::other("nowhere to flush"));
            }
            Ok(())
        }
    }

    /// Shared so a test can read what the adapter wrote.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Accepts this many more bytes and then reports a full disk.
    struct Fills {
        room: Arc<Mutex<usize>>,
        to: Captured,
    }

    impl Write for Fills {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut room = self.room.lock().unwrap();
            let taken = bytes.len().min(*room);
            if taken == 0 {
                return Err(ErrorKind::StorageFull.into());
            }
            *room -= taken;
            self.to.write(&bytes[..taken])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Holds each write until the test lets it go.
    struct Held {
        entered: SyncSender<()>,
        release: Receiver<()>,
        to: Captured,
    }

    impl Write for Held {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.entered.send(()).is_ok() {
                let _ = self.release.recv();
            }
            self.to.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The valid records in an output, which must form one unbroken chain.
    fn chained(captured: &Captured) -> Vec<serde_json::Value> {
        let written = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let records: Vec<serde_json::Value> = written
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        for (at, pair) in records.windows(2).enumerate() {
            assert_eq!(pair[1]["previous"], pair[0]["digest"], "after {at}");
        }
        records
    }

    fn a_session() -> Session {
        SessionStore::new(
            TestClock::at(1_000),
            Lifetime {
                idle: 10_000,
                max: 60_000,
                grace: 5_000,
            },
            8,
        )
        .open(
            PrincipalId::parse("alice").unwrap(),
            HostId::parse("dns1").unwrap(),
            RoleId::parse("readonly").unwrap(),
            Purpose::parse("find out why the deploy did nothing").unwrap(),
            AccessClass::ReadOnly,
        )
        .unwrap()
    }

    /// The production adapter, not a stand-in for it: what has to be true here is
    /// that a real entry becomes a complete line at the adapter's output
    /// boundary.
    #[test]
    fn an_entry_becomes_a_line_that_says_what_it_was() {
        let captured = Captured::default();
        let ledger = Ledger::recording_to(
            TestClock::at(1_000),
            Arc::new(ToAuditOutput::to(captured.clone()).unwrap()),
        );

        let session = a_session();
        ledger.record_session_opened(&session).unwrap();

        let written = captured.0.lock().unwrap().clone();
        let written = String::from_utf8(written).unwrap();
        assert_eq!(written.lines().count(), 1, "not one line: {written}");

        let line: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
        let field = |name: &str| line.get(name).cloned().unwrap_or(serde_json::Value::Null);
        assert_eq!(field("session"), session.id.as_str());
        assert_eq!(field("principal"), "alice");
        assert!(
            field("digest").is_string() && field("event").is_object(),
            "the line does not carry the entry: {line}"
        );
    }

    /// An entry that could not leave is not an entry anything may run on. The
    /// record refuses it rather than letting an effect begin without a complete
    /// entry beyond the process boundary.
    #[test]
    fn an_entry_that_cannot_leave_is_not_recorded_at_all() {
        let ledger = Ledger::recording_to(
            TestClock::at(1_000),
            Arc::new(ToAuditOutput::to(RefusesWrite).unwrap()),
        );

        let refused = ledger.record_session_opened(&a_session()).unwrap_err();
        assert!(
            matches!(refused, ssh_core::audit::AuditError::NotRecorded { .. }),
            "unexpected error: {refused:?}"
        );
        assert!(
            ledger.entries().is_empty(),
            "the record kept an entry it could not ship"
        );
        assert!(
            ledger.verify().is_ok(),
            "refusing to record broke the chain"
        );
    }

    /// Writing is not enough: the selected boundary is crossed only after the
    /// complete line has also been flushed.
    #[test]
    fn an_entry_that_cannot_be_flushed_is_not_recorded_at_all() {
        let ledger = Ledger::recording_to(
            TestClock::at(1_000),
            Arc::new(ToAuditOutput::to(RefusesFlush).unwrap()),
        );

        let refused = ledger.record_session_opened(&a_session()).unwrap_err();
        assert!(
            matches!(refused, ssh_core::audit::AuditError::NotRecorded { .. }),
            "unexpected error: {refused:?}"
        );
        assert!(
            ledger.entries().is_empty(),
            "the record kept an entry that was not flushed"
        );
        assert!(
            ledger.verify().is_ok(),
            "refusing to record broke the chain"
        );
    }

    /// A completed line can no longer be refused, so it is never reported as
    /// unwritten and followed by another record in its place.
    #[test]
    fn a_completed_record_is_flushed_again_rather_than_refused() {
        let captured = Captured::default();
        let ledger = Ledger::recording_to(
            TestClock::at(1_000),
            Arc::new(
                ToAuditOutput::to(RefusesLastFlush {
                    to: captured.clone(),
                    refused: false,
                })
                .unwrap(),
            ),
        );
        ledger.record_session_opened(&a_session()).unwrap();
        ledger.record_session_opened(&a_session()).unwrap();
        assert_eq!(chained(&captured).len(), 2);
    }

    /// A slow write is only slow. Its caller waits and is recorded, callers
    /// behind it are told why they cannot start, and work then carries on.
    #[test]
    fn a_stalled_write_is_waited_for_and_refuses_new_work_until_it_lands() {
        let captured = Captured::default();
        let (entered, writing) = sync_channel(0);
        let (release, released) = sync_channel(0);
        let output = Arc::new(
            ToAuditOutput::to_within(
                Held {
                    entered,
                    release: released,
                    to: captured.clone(),
                },
                Duration::from_millis(10),
            )
            .unwrap(),
        );
        let ledger = Ledger::recording_to(TestClock::at(1_000), output.clone());

        std::thread::scope(|scope| {
            let slow = scope.spawn(|| ledger.record_session_opened(&a_session()));
            writing.recv().unwrap();
            while output.ready().is_ok() {
                std::thread::yield_now();
            }
            let refused = ledger.record_session_opened(&a_session()).unwrap_err();
            assert!(
                refused.to_string().contains("has not finished"),
                "the caller was not told why: {refused}"
            );
            // Later writes go straight through.
            drop(writing);
            release.send(()).unwrap();
            slow.join().unwrap().unwrap();
        });

        ledger.record_session_opened(&a_session()).unwrap();
        assert_eq!(chained(&captured).len(), 2);
        assert!(ledger.verify().is_ok());
    }

    /// A full disk stops work only while it is full. However much of the
    /// refused record got out, it never reads as a record, and the one written
    /// after it takes its place in the chain.
    #[test]
    fn recording_resumes_after_a_failed_write_without_a_false_record() {
        let whole_record_without_its_newline = {
            let captured = Captured::default();
            let ledger = Ledger::recording_to(
                TestClock::at(1_000),
                Arc::new(ToAuditOutput::to(captured.clone()).unwrap()),
            );
            ledger.record_session_opened(&a_session()).unwrap();
            captured.0.lock().unwrap().len() - 1
        };
        for accepted in [0, 10, whole_record_without_its_newline] {
            let captured = Captured::default();
            let room = Arc::new(Mutex::new(usize::MAX));
            let ledger = Ledger::recording_to(
                TestClock::at(1_000),
                Arc::new(
                    ToAuditOutput::to(Fills {
                        room: Arc::clone(&room),
                        to: captured.clone(),
                    })
                    .unwrap(),
                ),
            );
            ledger.record_session_opened(&a_session()).unwrap();

            *room.lock().unwrap() = accepted;
            for _ in 0..2 {
                let refused = ledger.record_session_opened(&a_session()).unwrap_err();
                assert!(
                    refused.to_string().contains("no storage space"),
                    "the caller was not told why: {refused}"
                );
            }

            *room.lock().unwrap() = usize::MAX;
            ledger.record_session_opened(&a_session()).unwrap();
            assert_eq!(chained(&captured).len(), 2, "{accepted} bytes accepted");
            assert_eq!(
                captured
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count(),
                if accepted == 0 { 2 } else { 3 },
                "a refused record left more than its own unfinished line"
            );
        }
    }
}
