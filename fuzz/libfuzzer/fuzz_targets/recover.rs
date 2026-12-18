//! Coverage-guided fuzzing of recovery (libFuzzer)
//!
//! Random bytes almost never pass the record checksums, so this builds a valid WAL from the
//! input first, and then damages its fragments (flips bytes, truncates them, overwrites or
//! appends bytes, or replaces a fragment completely).
//!
//! Recovery must never panic, and if it succeeds:
//!
//! - it returns only records that were appended, in order (corrupted ones may be missing)
//! - the WAL can be appended to, and a second recovery returns the same records plus the
//!   appended one
//!
//! Usage: `cargo fuzz run --fuzz-dir fuzz/libfuzzer recover` (from the repository root)

#![no_main]

use arbitrary::Arbitrary;
use hwal::{DurabilityLevel, RecoveryMode, Wal};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    skip_corrupted: bool,
    preallocate: bool,

    /// Records to append, each optionally after rotating
    records: Vec<(bool, Vec<u8>)>,

    damage: Vec<Damage>,
}

/// Damage to a fragment (selected modulo the number of fragments)
#[derive(Arbitrary, Debug)]
enum Damage {
    Xor {
        fragment: u8,
        pos: u16,
        mask: u8,
    },
    Truncate {
        fragment: u8,
        len: u16,
    },
    Overwrite {
        fragment: u8,
        pos: u16,
        bytes: Vec<u8>,
    },
    Append {
        fragment: u8,
        bytes: Vec<u8>,
    },
    Replace {
        fragment: u8,
        bytes: Vec<u8>,
    },
}

impl Damage {
    fn fragment(&self) -> u8 {
        match self {
            Self::Xor { fragment, .. }
            | Self::Truncate { fragment, .. }
            | Self::Overwrite { fragment, .. }
            | Self::Append { fragment, .. }
            | Self::Replace { fragment, .. } => *fragment,
        }
    }

    fn apply(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Xor { pos, mask, .. } => {
                if !bytes.is_empty() {
                    let len = bytes.len();
                    bytes[usize::from(*pos) % len] ^= mask;
                }
            }
            Self::Truncate { len, .. } => bytes.truncate(usize::from(*len)),
            Self::Overwrite {
                pos, bytes: new, ..
            } => {
                let pos = usize::from(*pos) % (bytes.len() + 1);
                let end = (pos + new.len()).min(bytes.len());
                bytes.splice(pos..end, new.iter().copied());
            }
            Self::Append { bytes: new, .. } => bytes.extend_from_slice(new),
            Self::Replace { bytes: new, .. } => bytes.clone_from(new),
        }
    }
}

fn recover_all(wal: &mut Wal) -> hwal::Result<Vec<Vec<u8>>> {
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    Ok(recovered)
}

fuzz_target!(|input: Input| {
    let mode = if input.skip_corrupted {
        RecoveryMode::SkipCorrupted
    } else {
        RecoveryMode::TolerateCorruptTail
    };
    let preallocation_bytes = if input.preallocate { 512 } else { 0 };
    let builder = || {
        Wal::builder()
            .with_recovery_mode(mode)
            .with_preallocation_bytes(preallocation_bytes)
    };

    let dir = tempfile::tempdir().expect("should create temp dir");

    let mut appended = Vec::new();
    {
        let mut wal = builder().create_new(dir.path()).expect("should create WAL");

        for (rotate, payload) in input.records.iter().take(64) {
            if *rotate {
                wal.rotate().expect("should rotate");
            }
            wal.append(payload).expect("should append");
            appended.push(payload.clone());
        }

        wal.flush(DurabilityLevel::SyncAll).expect("should flush");
    }

    let mut fragments: Vec<_> = std::fs::read_dir(dir.path())
        .expect("should list WAL")
        .map(|dirent| dirent.expect("should list WAL").path())
        .collect();
    fragments.sort();

    for damage in input.damage.iter().take(8) {
        let path = &fragments[usize::from(damage.fragment()) % fragments.len()];

        let mut bytes = std::fs::read(path).expect("should read fragment");
        damage.apply(&mut bytes);
        std::fs::write(path, bytes).expect("should write fragment");
    }

    let Ok(mut wal) = builder().open(dir.path()) else {
        return;
    };

    let Ok(recovered) = recover_all(&mut wal) else {
        return;
    };

    // NOTE: Only appended records, in order (damage can remove any of them)
    let mut expected = appended.iter();
    for record in &recovered {
        assert!(
            expected.any(|e| e == record),
            "recovered a record that was not appended (or out of order)",
        );
    }

    if mode == RecoveryMode::TolerateCorruptTail {
        assert_eq!(
            &appended[..recovered.len()],
            &recovered[..],
            "recovered records should be a prefix of the appended ones",
        );
    }

    // NOTE: After recovery, the WAL has to be usable again
    wal.append(b"after recovery").expect("should append");
    wal.flush(DurabilityLevel::SyncAll).expect("should flush");
    drop(wal);

    let mut wal = builder().open(dir.path()).expect("should reopen");
    let again = recover_all(&mut wal).expect("should recover again");

    let mut expected = recovered;
    expected.push(b"after recovery".to_vec());
    assert_eq!(expected, again, "second recovery should be stable");
});
