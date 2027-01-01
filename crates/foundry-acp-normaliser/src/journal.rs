use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum number of committed prompt IDs retained in memory by
/// [`RecoverableStdioJournal`] for `no_prompt_replay` enforcement.
pub const DEFAULT_MAX_COMMITTED_PROMPTS: usize = 10_000;

/// Configuration for [`RecoverableStdioJournal`] retention bounds (ADR 4.2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalConfig {
    /// Maximum number of records retained in memory before evicting oldest.
    pub max_records: usize,
    /// Maximum aggregate payload bytes retained in memory before evicting oldest.
    pub max_bytes: usize,
    /// Maximum number of committed prompt IDs retained in memory for
    /// `no_prompt_replay` checks before evicting oldest (FIFO).
    pub max_committed_prompts: usize,
}

impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            max_records: 1_024,
            max_bytes: 4 * 1024 * 1024,
            max_committed_prompts: DEFAULT_MAX_COMMITTED_PROMPTS,
        }
    }
}

/// A single fenced, sequence-numbered, checksummed stdio journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalRecord {
    pub boot_id: String,
    pub seq: u64,
    pub payload: String,
    pub checksum: u64,
}

impl JournalRecord {
    /// Constructs a new record with a computed FNV-1a 64-bit integrity checksum.
    pub fn new(boot_id: impl Into<String>, seq: u64, payload: impl Into<String>) -> Self {
        let boot_id = boot_id.into();
        let payload = payload.into();
        let checksum = compute_record_checksum(&boot_id, seq, &payload);
        Self {
            boot_id,
            seq,
            payload,
            checksum,
        }
    }

    /// Returns `true` if the stored checksum matches the record's contents.
    pub fn verify_checksum(&self) -> bool {
        compute_record_checksum(&self.boot_id, self.seq, &self.payload) == self.checksum
    }
}

/// Errors produced by [`RecoverableStdioJournal`] invariant checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JournalError {
    #[error("stale boot_id fenced: expected '{expected}', found '{found}'")]
    StaleBootId { expected: String, found: String },
    #[error("sequence gap detected: expected seq {expected}, found {found}")]
    SequenceGap { expected: u64, found: u64 },
    #[error("non-monotonic sequence number: expected seq {expected}, found {found}")]
    NonMonotonicSeq { expected: u64, found: u64 },
    #[error(
        "record checksum mismatch at seq {seq}: expected {expected:#018x}, found {found:#018x}"
    )]
    ChecksumMismatch { seq: u64, expected: u64, found: u64 },
    #[error("record payload ({size} bytes) exceeds journal max_bytes ({max_bytes})")]
    RecordTooLarge { size: usize, max_bytes: usize },
    #[error("acknowledged input cursor cannot regress from {current} to {attempted}")]
    AckRegression { current: u64, attempted: u64 },
    #[error("acknowledged input cursor {attempted} exceeds latest sequence {latest}")]
    AckOutOfRange { latest: u64, attempted: u64 },
    #[error("prompt '{prompt_id}' was already committed; reconnect replay is forbidden")]
    PromptReplayForbidden { prompt_id: String },
}

/// Compact, self-contained recoverable stdio journal implementing ADR 4.2.9:
/// - `boot_id` fencing (rejects records from stale boot IDs)
/// - monotonic sequence numbers + sequence-gap detection
/// - per-record FNV-1a 64-bit integrity checksum with corruption rejection
/// - bounded retention (max records and max bytes, evicting oldest)
/// - acknowledged input cursor tracking (`ack_seq`)
/// - explicit `no_prompt_replay` guard preventing reconnect prompt replay
///
/// Note on scope and durability:
/// - Each direction (inbound vs outbound) uses its own `RecoverableStdioJournal`
///   instance for `ack_seq` and sequence numbering.
/// - `committed_prompts` is in-memory per journal instance and bounded by
///   `JournalConfig::max_committed_prompts` (FIFO eviction). Callers requiring
///   cross-restart durability must replay committed prompt IDs from persistent
///   storage on startup.
#[derive(Debug, Clone)]
pub struct RecoverableStdioJournal {
    boot_id: String,
    config: JournalConfig,
    next_seq: u64,
    ack_seq: u64,
    retained_bytes: usize,
    records: VecDeque<JournalRecord>,
    committed_prompts: BTreeSet<String>,
    committed_prompt_order: VecDeque<String>,
}

impl RecoverableStdioJournal {
    /// Creates a new journal fenced to `boot_id` with bounded retention `config`.
    pub fn new(boot_id: impl Into<String>, config: JournalConfig) -> Self {
        Self {
            boot_id: boot_id.into(),
            config: JournalConfig {
                max_records: config.max_records.max(1),
                max_bytes: config.max_bytes.max(1),
                max_committed_prompts: config.max_committed_prompts.max(1),
            },
            next_seq: 1,
            ack_seq: 0,
            retained_bytes: 0,
            records: VecDeque::new(),
            committed_prompts: BTreeSet::new(),
            committed_prompt_order: VecDeque::new(),
        }
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    pub fn ack_seq(&self) -> u64 {
        self.ack_seq
    }

    pub fn retained_len(&self) -> usize {
        self.records.len()
    }

    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Appends a new local payload with the next monotonic sequence number and
    /// computes its integrity checksum.
    pub fn append(&mut self, payload: impl Into<String>) -> Result<JournalRecord, JournalError> {
        let payload = payload.into();
        if payload.len() > self.config.max_bytes {
            return Err(JournalError::RecordTooLarge {
                size: payload.len(),
                max_bytes: self.config.max_bytes,
            });
        }
        let seq = self.next_seq;
        let record = JournalRecord::new(self.boot_id.clone(), seq, payload);
        self.next_seq = self.next_seq.saturating_add(1);
        self.push_bounded(record.clone());
        Ok(record)
    }

    /// Ingests an externally received/replayed [`JournalRecord`], enforcing
    /// `boot_id` fencing, checksum integrity, monotonic sequence ordering, and
    /// bounded retention.
    pub fn ingest_record(&mut self, record: JournalRecord) -> Result<(), JournalError> {
        if record.boot_id != self.boot_id {
            return Err(JournalError::StaleBootId {
                expected: self.boot_id.clone(),
                found: record.boot_id,
            });
        }
        let expected_checksum =
            compute_record_checksum(&record.boot_id, record.seq, &record.payload);
        if record.checksum != expected_checksum {
            return Err(JournalError::ChecksumMismatch {
                seq: record.seq,
                expected: expected_checksum,
                found: record.checksum,
            });
        }
        if record.seq > self.next_seq {
            return Err(JournalError::SequenceGap {
                expected: self.next_seq,
                found: record.seq,
            });
        }
        if record.seq < self.next_seq {
            return Err(JournalError::NonMonotonicSeq {
                expected: self.next_seq,
                found: record.seq,
            });
        }
        if record.payload.len() > self.config.max_bytes {
            return Err(JournalError::RecordTooLarge {
                size: record.payload.len(),
                max_bytes: self.config.max_bytes,
            });
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.push_bounded(record);
        Ok(())
    }

    /// Returns all retained records strictly after `last_seen_seq`, or returns
    /// `JournalError::SequenceGap` if older records were evicted before
    /// `last_seen_seq + 1`.
    pub fn replay_since(&self, last_seen_seq: u64) -> Result<Vec<&JournalRecord>, JournalError> {
        let latest = self.latest_seq();
        if last_seen_seq == latest {
            return Ok(Vec::new());
        }
        if last_seen_seq > latest {
            return Err(JournalError::SequenceGap {
                expected: latest,
                found: last_seen_seq,
            });
        }
        if let Some(oldest) = self.records.front()
            && last_seen_seq.saturating_add(1) < oldest.seq
        {
            return Err(JournalError::SequenceGap {
                expected: last_seen_seq.saturating_add(1),
                found: oldest.seq,
            });
        }
        Ok(self
            .records
            .iter()
            .filter(|r| r.seq > last_seen_seq)
            .collect())
    }

    /// Advances the acknowledged input cursor (`ack_seq`), rejecting regression
    /// or out-of-range sequence numbers.
    pub fn acknowledge_input(&mut self, seq: u64) -> Result<u64, JournalError> {
        if seq < self.ack_seq {
            return Err(JournalError::AckRegression {
                current: self.ack_seq,
                attempted: seq,
            });
        }
        let latest = self.latest_seq();
        if seq > latest {
            return Err(JournalError::AckOutOfRange {
                latest,
                attempted: seq,
            });
        }
        self.ack_seq = seq;
        Ok(self.ack_seq)
    }

    /// Explicit `no_prompt_replay` guard: records `prompt_id` as committed and
    /// rejects any duplicate/reconnect replay of an already-committed prompt.
    ///
    /// Retention is bounded by `JournalConfig::max_committed_prompts` with FIFO
    /// eviction; this set is in-memory per journal instance.
    pub fn guard_no_prompt_replay(
        &mut self,
        prompt_id: impl Into<String>,
    ) -> Result<(), JournalError> {
        let prompt_id = prompt_id.into();
        if !self.committed_prompts.insert(prompt_id.clone()) {
            return Err(JournalError::PromptReplayForbidden { prompt_id });
        }
        self.committed_prompt_order.push_back(prompt_id);
        while self.committed_prompt_order.len() > self.config.max_committed_prompts {
            if let Some(evicted) = self.committed_prompt_order.pop_front() {
                self.committed_prompts.remove(&evicted);
            }
        }
        Ok(())
    }

    /// Returns `true` if `prompt_id` has already been committed and must not be
    /// replayed across a reconnect.
    pub fn is_prompt_committed(&self, prompt_id: &str) -> bool {
        self.committed_prompts.contains(prompt_id)
    }

    fn push_bounded(&mut self, record: JournalRecord) {
        self.retained_bytes = self.retained_bytes.saturating_add(record.payload.len());
        self.records.push_back(record);
        while self.records.len() > self.config.max_records
            || self.retained_bytes > self.config.max_bytes
        {
            if let Some(evicted) = self.records.pop_front() {
                self.retained_bytes = self.retained_bytes.saturating_sub(evicted.payload.len());
            } else {
                break;
            }
        }
    }
}

/// Deterministic FNV-1a 64-bit integrity checksum over length-prefixed
/// `(boot_id, seq, payload)` bytes.
pub fn compute_record_checksum(boot_id: &str, seq: u64, payload: &str) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };

    feed(&(boot_id.len() as u64).to_le_bytes());
    feed(boot_id.as_bytes());
    feed(&seq.to_le_bytes());
    feed(&(payload.len() as u64).to_le_bytes());
    feed(payload.as_bytes());
    hash
}
