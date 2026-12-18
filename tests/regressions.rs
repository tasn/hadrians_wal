// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use hwal::DurabilityLevel::SyncAll;
use hwal::{RecoveryMode, Wal};
use tempfile::tempdir;

fn recover_all(wal: &mut Wal) -> hwal::Result<Vec<Vec<u8>>> {
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    Ok(recovered)
}

/// A crash tears the payload of an unsynced record (its frame header survives), so recovery
/// skips it. Records synced after that must survive pruning the fragments before it.
///
/// Found by the model-based fuzzer (seed 11)
///
/// KNOWN BUG (`RecoveryMode::SkipCorrupted` only): recovery skips the torn record, but keeps
/// its frame in the fragment, and new records are appended after it. A frame with a corrupted
/// payload is only skipped if its seqno is the expected one, which is unknown for the first
/// record of the WAL. Once the older fragments are pruned, the skipped frame is the first
/// record of the WAL, so it is treated as garbage: the fragment ends there, and all records
/// after it (synced or not) are cut off by `finish`.
///
/// Possible fixes:
///
/// 1. Treat skipped frames at the end of the WAL as a torn tail: `finish` truncates the
///    active fragment after the last *valid* record, as in `TolerateCorruptTail`. Then a torn
///    record never stays in the WAL, which fixes this (crash) case. A record corrupted later
///    (bit rot) in the middle of a fragment can still cause it, though.
/// 2. Know the first seqno of the WAL without reading its first record, e.g. by storing the
///    base seqno in the fragment file name, or in a small file that is written when pruning.
///    Then the first record can be checked like any other, which fixes both cases.
#[test_log::test]
#[ignore = "known bug: once the fragments before it are pruned, a skipped (torn) frame is the \
            first of the WAL, so it is treated as garbage, and the later records are cut off \
            (see the doc comment for possible fixes)"]
fn torn_record_does_not_lose_later_records_after_pruning() -> hwal::Result<()> {
    let dir = tempdir()?;
    let builder = || Wal::builder().with_recovery_mode(RecoveryMode::SkipCorrupted);

    let torn_end;
    {
        let mut wal = builder().create_new(dir.path())?;
        wal.append(b"sealed")?;
        wal.rotate()?;
        wal.append(&[0xAB; 100])?;
        torn_end = wal.active_fragment_size();
    }

    // NOTE: The crash loses the end of the payload (it was not synced)
    let active = dir.path().join("1.hwal");
    let mut bytes = std::fs::read(&active)?;
    bytes.truncate(torn_end as usize - 10);
    bytes.resize(torn_end as usize, 0);
    std::fs::write(&active, bytes)?;

    {
        let mut wal = builder().open(dir.path())?;
        assert_eq!(vec![b"sealed".to_vec()], recover_all(&mut wal)?);

        wal.append(b"synced")?;
        wal.flush(SyncAll)?;

        wal.prune(|_| true)?;
    }

    let mut wal = builder().open(dir.path())?;
    assert_eq!(vec![b"synced".to_vec()], recover_all(&mut wal)?);

    Ok(())
}

/// Garbage after the magic that looks like a varint that never ends must end the fragment
/// (like any other invalid record), not panic
///
/// Found by the libFuzzer target
#[test_log::test]
fn overlong_varint_in_garbage_tail_does_not_panic() -> hwal::Result<()> {
    for mode in [
        RecoveryMode::TolerateCorruptTail,
        RecoveryMode::SkipCorrupted,
    ] {
        let dir = tempdir()?;

        // NOTE: The first record stores its seqno as a fixed u64, the second one as a varint
        {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"first")?;
            wal.flush(SyncAll)?;
        }

        let mut garbage = b"HW\0\0".to_vec();
        garbage.extend([0x80; 16]);
        garbage.push(0x01);

        let fragment = dir.path().join("0.hwal");
        let mut bytes = std::fs::read(&fragment)?;
        bytes.extend(&garbage);
        std::fs::write(&fragment, bytes)?;

        let mut wal = Wal::builder().with_recovery_mode(mode).open(dir.path())?;
        assert_eq!(vec![b"first".to_vec()], recover_all(&mut wal)?, "{mode:?}");
    }

    Ok(())
}
