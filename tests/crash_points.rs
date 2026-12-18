// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Simulates a crash at every interesting byte offset of the active fragment
//!
//! A crash can lose any data that was not synced yet. For every offset in the active
//! fragment, the fragment is cut off there (truncated, or zeroed until its end, which is
//! what a preallocated fragment looks like), and recovery has to return exactly the records
//! that were completely written before that offset, and the WAL has to stay usable.

use std::path::Path;

use hwal::DurabilityLevel::SyncAll;
use hwal::{RecoveryMode, Wal};
use tempfile::tempdir;

/// How the unsynced part of the active fragment was lost
#[derive(Clone, Copy, Debug)]
enum Damage {
    /// The file ends at the offset
    Truncate,

    /// The file keeps its size, but everything from the offset on is zero
    ZeroFill,
}

struct Pristine {
    /// The files of the WAL (name, contents)
    files: Vec<(String, Vec<u8>)>,

    /// The name of the active fragment
    active: String,

    /// Records of the sealed fragments (never damaged)
    sealed_records: Vec<Vec<u8>>,

    /// Records of the active fragment, with the offset each one ends at
    active_records: Vec<(Vec<u8>, u64)>,
}

fn payloads() -> Vec<Vec<u8>> {
    // NOTE: Lengths around the varint boundary (127/128), an empty payload
    // and one that is larger than a header
    [0usize, 1, 5, 127, 128, 3, 200, 0, 17]
        .iter()
        .enumerate()
        .map(|(i, &len)| (0..len).map(|b| (b * 31 + i) as u8).collect())
        .collect()
}

fn build(path: &Path, preallocation_bytes: u64, with_sealed: bool) -> hwal::Result<Pristine> {
    let mut wal = Wal::builder()
        .with_preallocation_bytes(preallocation_bytes)
        .create_new(path)?;

    let mut sealed_records = Vec::new();

    if with_sealed {
        for payload in [b"sealed 0".to_vec(), Vec::new(), b"sealed 2".to_vec()] {
            wal.append(&payload)?;
            sealed_records.push(payload);
        }
        wal.rotate()?;
    }

    let mut active_records = Vec::new();

    for payload in payloads() {
        wal.append(&payload)?;
        active_records.push((payload, wal.active_fragment_size()));
    }

    wal.flush(SyncAll)?;
    let active = format!("{}.hwal", wal.active_fragment_id());
    drop(wal);

    let mut files = Vec::new();
    for dirent in std::fs::read_dir(path)? {
        let dirent = dirent?;
        files.push((
            dirent.file_name().to_string_lossy().into_owned(),
            std::fs::read(dirent.path())?,
        ));
    }

    Ok(Pristine {
        files,
        active,
        sealed_records,
        active_records,
    })
}

/// Restores the WAL into `path` and damages the active fragment from `offset` on
fn restore_damaged(
    path: &Path,
    pristine: &Pristine,
    offset: usize,
    damage: Damage,
) -> std::io::Result<()> {
    for dirent in std::fs::read_dir(path)? {
        std::fs::remove_file(dirent?.path())?;
    }

    for (name, contents) in &pristine.files {
        let mut contents = contents.clone();

        if *name == pristine.active {
            match damage {
                Damage::Truncate => contents.truncate(offset),
                Damage::ZeroFill => {
                    for byte in contents.iter_mut().skip(offset) {
                        *byte = 0;
                    }
                }
            }
        }

        std::fs::write(path.join(name), contents)?;
    }

    Ok(())
}

fn recover_all(wal: &mut Wal) -> hwal::Result<(Vec<Vec<u8>>, usize)> {
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }

    let skipped = recovery.skipped_count();
    recovery.finish()?;

    Ok((recovered, skipped))
}

/// Every offset inside a frame header, and the start, middle and end of every payload
///
/// NOTE: A cut anywhere inside a payload is handled the same way, and every offset is slow
/// on a real disk (recovery syncs)
fn crash_offsets(records: &[(Vec<u8>, u64)], written_len: u64) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut start = 0;

    for (payload, end) in records {
        let payload_start = end - payload.len() as u64;

        offsets.extend(start..=payload_start);
        offsets.extend([
            payload_start + 1,
            payload_start + payload.len() as u64 / 2,
            end - 1,
            *end,
        ]);

        start = *end;
    }

    // NOTE: Also past the end of the written records (into the preallocated space)
    offsets.extend(written_len..written_len + 8);

    let mut offsets: Vec<usize> = offsets
        .into_iter()
        .filter(|&offset| offset <= written_len + 8)
        .map(|offset| offset as usize)
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

fn check_every_offset(
    preallocation_bytes: u64,
    with_sealed: bool,
    damage: Damage,
    mode: RecoveryMode,
) -> hwal::Result<()> {
    let pristine_dir = tempdir()?;
    let pristine = build(pristine_dir.path(), preallocation_bytes, with_sealed)?;

    let written_len = pristine
        .active_records
        .last()
        .map(|(_, end)| *end)
        .expect("should have records");

    let dir = tempdir()?;

    for offset in crash_offsets(&pristine.active_records, written_len) {
        let ctx = format!("offset={offset} damage={damage:?} mode={mode:?} prealloc={preallocation_bytes} sealed={with_sealed}");

        restore_damaged(dir.path(), &pristine, offset, damage)?;

        let surviving: Vec<_> = pristine
            .active_records
            .iter()
            .take_while(|(_, end)| *end <= offset as u64)
            .collect();

        let mut expected = pristine.sealed_records.clone();
        expected.extend(surviving.iter().map(|(payload, _)| payload.clone()));

        let mut wal = Wal::builder()
            .with_preallocation_bytes(preallocation_bytes)
            .with_recovery_mode(mode)
            .open(dir.path())?;

        let (recovered, skipped) = recover_all(&mut wal)?;

        assert_eq!(expected, recovered, "{ctx}");

        let valid_end = surviving.last().map_or(0, |(_, end)| *end);

        match mode {
            RecoveryMode::TolerateCorruptTail => {
                assert_eq!(0, skipped, "{ctx}");
                assert_eq!(valid_end, wal.active_fragment_size(), "{ctx}");
            }
            RecoveryMode::SkipCorrupted => {
                // NOTE: If the cut is inside a payload, and the frame header survived (zero-filled
                // file), the torn record is discarded, but its frame is kept
                assert!(skipped <= 1, "{ctx}");
                if skipped == 0 {
                    assert_eq!(valid_end, wal.active_fragment_size(), "{ctx}");
                }
            }
        }

        // NOTE: The WAL has to stay usable after the crash
        wal.append(b"after crash")?;
        wal.flush(SyncAll)?;
        drop(wal);

        let mut wal = Wal::builder()
            .with_preallocation_bytes(preallocation_bytes)
            .with_recovery_mode(mode)
            .open(dir.path())?;

        let (recovered, _) = recover_all(&mut wal)?;

        expected.push(b"after crash".to_vec());
        assert_eq!(expected, recovered, "{ctx} (after the crash)");
    }

    Ok(())
}

#[test]
fn crash_at_every_offset_truncated() -> hwal::Result<()> {
    for mode in [
        RecoveryMode::TolerateCorruptTail,
        RecoveryMode::SkipCorrupted,
    ] {
        for with_sealed in [false, true] {
            check_every_offset(0, with_sealed, Damage::Truncate, mode)?;
        }
    }
    Ok(())
}

#[test]
fn crash_at_every_offset_zero_filled() -> hwal::Result<()> {
    for mode in [
        RecoveryMode::TolerateCorruptTail,
        RecoveryMode::SkipCorrupted,
    ] {
        for with_sealed in [false, true] {
            check_every_offset(0, with_sealed, Damage::ZeroFill, mode)?;
        }
    }
    Ok(())
}

#[test]
fn crash_at_every_offset_preallocated() -> hwal::Result<()> {
    for mode in [
        RecoveryMode::TolerateCorruptTail,
        RecoveryMode::SkipCorrupted,
    ] {
        for with_sealed in [false, true] {
            for damage in [Damage::Truncate, Damage::ZeroFill] {
                check_every_offset(4_096, with_sealed, damage, mode)?;
            }
        }
    }
    Ok(())
}
