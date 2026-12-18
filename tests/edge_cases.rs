// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use std::path::Path;

use hwal::DurabilityLevel::{Buffer, SyncAll};
use hwal::Wal;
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

fn open_and_recover(path: &Path, preallocation_bytes: u64) -> hwal::Result<(Wal, Vec<Vec<u8>>)> {
    let mut wal = Wal::builder()
        .with_preallocation_bytes(preallocation_bytes)
        .open(path)?;
    let recovered = recover_all(&mut wal)?;
    Ok((wal, recovered))
}

/// Records that go past the preallocated size grow the fragment
#[test_log::test]
fn records_past_the_preallocated_size() -> hwal::Result<()> {
    const PREALLOCATED: u64 = 256;

    let dir = tempdir()?;
    let payloads: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 50]).collect();

    {
        let mut wal = Wal::builder()
            .with_preallocation_bytes(PREALLOCATED)
            .create_new(dir.path())?;

        for payload in &payloads {
            wal.append(payload)?;
        }
        assert!(wal.active_fragment_size() > PREALLOCATED);
    }

    let (mut wal, recovered) = open_and_recover(dir.path(), PREALLOCATED)?;
    assert_eq!(payloads, recovered);

    // NOTE: Recovery does not cut the fragment down to the preallocated size
    let size = wal.active_fragment_size();
    assert!(size > PREALLOCATED);
    assert_eq!(size, std::fs::metadata(dir.path().join("0.hwal"))?.len());

    wal.append(b"more")?;
    wal.flush(SyncAll)?;
    drop(wal);

    let (_, recovered) = open_and_recover(dir.path(), PREALLOCATED)?;
    assert_eq!(payloads.len() + 1, recovered.len());

    Ok(())
}

/// A WAL whose only fragment is empty (e.g. a crash right after creating it)
#[test_log::test]
fn only_an_empty_fragment() -> hwal::Result<()> {
    for preallocated in [0, 4_096] {
        let dir = tempdir()?;
        std::fs::File::create(dir.path().join("0.hwal"))?.set_len(preallocated)?;

        let (mut wal, recovered) = open_and_recover(dir.path(), preallocated)?;
        assert!(recovered.is_empty());
        assert_eq!(0, wal.active_fragment_size());

        wal.append(b"first")?;
        wal.flush(SyncAll)?;
        drop(wal);

        let (_, recovered) = open_and_recover(dir.path(), preallocated)?;
        assert_eq!(vec![b"first".to_vec()], recovered);
    }

    Ok(())
}

/// Opening or creating a WAL in a folder that does not exist (or is a file) fails
#[test_log::test]
fn missing_or_invalid_folder() -> hwal::Result<()> {
    let dir = tempdir()?;

    let missing = dir.path().join("missing");
    assert!(Wal::builder().open(&missing).is_err());
    assert!(Wal::builder().create_new(&missing).is_err());

    let file = dir.path().join("file");
    std::fs::write(&file, b"not a folder")?;
    assert!(Wal::builder().open(&file).is_err());
    assert!(Wal::builder().create_new(&file).is_err());

    Ok(())
}

/// Recovering twice in a row returns the same records, and does not change the WAL
#[test_log::test]
fn recover_twice() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.rotate()?;
        wal.append(b"1")?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let first = recover_all(&mut wal)?;
    let size = wal.active_fragment_size();

    let second = recover_all(&mut wal)?;
    assert_eq!(first, second);
    assert_eq!(size, wal.active_fragment_size());
    assert_eq!(1, wal.sealed_fragment_count());

    wal.append(b"2")?;
    wal.flush(SyncAll)?;
    drop(wal);

    let (_, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(vec![b"0".to_vec(), b"1".to_vec(), b"2".to_vec()], recovered);

    Ok(())
}

/// Recovering again after appending (synced or not) must not lose or duplicate records
///
/// KNOWN BUG: `recover` reads the fragments from disk, but does not flush the write buffer
/// first. `finish` then truncates the active fragment to the last record on disk and resets
/// the seqno, and the buffered record is written there later, with a seqno that the next
/// appended record reuses. Every later recovery fails with `SequenceGap`, so the whole WAL
/// cannot be recovered anymore.
///
/// This is the same problem as in `append_without_recover_does_not_overwrite`: the write
/// position and seqno of a `Wal` are only valid right after a recovery was finished (or after
/// `create_new`), but nothing enforces that.
///
/// Possible fixes:
///
/// 1. Make `recover` flush the write buffer first (`DurabilityLevel::Buffer` is enough), and
///    make `append` (and `rotate`) fail with an error until a recovery was finished after
///    `open`. Small change, keeps the API.
/// 2. Make it impossible in the API: `Builder::open` returns the `Recovery` (or a type that
///    can only be recovered), and `Recovery::finish` returns the `Wal`. Then a `Wal` that can
///    be written to has always been recovered, and `recover` on a `Wal` goes away (or becomes
///    a read-only replay).
#[test_log::test]
#[ignore = "known bug: recover() does not flush the write buffer, so the next record reuses a \
            seqno and the WAL cannot be recovered anymore (see the doc comment for possible fixes)"]
fn recover_again_after_appending() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    assert_eq!(vec![b"0".to_vec()], recover_all(&mut wal)?);

    wal.append(b"1")?;
    wal.flush(SyncAll)?;
    assert_eq!(vec![b"0".to_vec(), b"1".to_vec()], recover_all(&mut wal)?);

    // NOTE: Only buffered
    wal.append(b"2")?;
    wal.flush(Buffer)?;
    wal.append(b"3")?;

    let recovered = recover_all(&mut wal)?;

    wal.append(b"4")?;
    wal.flush(SyncAll)?;
    drop(wal);

    let (_, after) = open_and_recover(dir.path(), 0)?;
    assert_eq!(recovered.len() + 1, after.len(), "should not lose records");
    assert_eq!(
        vec![
            b"0".to_vec(),
            b"1".to_vec(),
            b"2".to_vec(),
            b"3".to_vec(),
            b"4".to_vec(),
        ],
        after,
    );

    Ok(())
}

/// Appending to an opened WAL without recovering it first must not destroy its records
///
/// KNOWN BUG: `open` sets the writer to the start of the active fragment, with seqno 0 and an
/// active size of 0 (only `Recovery::finish` sets them right), so `append` overwrites the
/// existing records. See `recover_again_after_appending` for the cause and possible fixes.
#[test_log::test]
#[ignore = "known bug: append() before recovering overwrites the existing records \
            (see `recover_again_after_appending` for possible fixes)"]
fn append_without_recover_does_not_overwrite() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"existing record")?;
    }

    {
        let mut wal = Wal::builder().open(dir.path())?;

        // NOTE: Refusing to append (an error) would be fine, too
        if wal.append(b"new").is_ok() {
            wal.flush(SyncAll)?;
        }
    }

    let (_, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(Some(&b"existing record".to_vec()), recovered.first());

    Ok(())
}

/// Many fragments, pruned in steps
#[test_log::test]
fn many_fragments() -> hwal::Result<()> {
    const FRAGMENTS: u64 = 500;

    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        for i in 0..FRAGMENTS {
            wal.append(&i.to_le_bytes())?;
            wal.rotate()?;
        }
        assert_eq!(FRAGMENTS as usize, wal.sealed_fragment_count());
    }

    let (mut wal, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(FRAGMENTS as usize, recovered.len());
    assert_eq!(FRAGMENTS, wal.active_fragment_id());

    wal.prune(|id| id < FRAGMENTS / 2)?;
    drop(wal);

    let (mut wal, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(
        (FRAGMENTS / 2..FRAGMENTS)
            .map(|i| i.to_le_bytes().to_vec())
            .collect::<Vec<_>>(),
        recovered,
    );

    wal.prune(|_| true)?;
    assert_eq!(0, wal.sealed_fragment_count());
    drop(wal);

    let (_, recovered) = open_and_recover(dir.path(), 0)?;
    assert!(recovered.is_empty());

    Ok(())
}

/// Fragment IDs up to the largest one work
#[test_log::test]
fn fragment_ids_near_the_maximum() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.rotate()?;
        wal.append(b"1")?;
    }

    let first = u64::MAX - 2;
    std::fs::rename(
        dir.path().join("0.hwal"),
        dir.path().join(format!("{first}.hwal")),
    )?;
    std::fs::rename(
        dir.path().join("1.hwal"),
        dir.path().join(format!("{}.hwal", first + 1)),
    )?;

    let (mut wal, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(vec![b"0".to_vec(), b"1".to_vec()], recovered);
    assert_eq!(first + 1, wal.active_fragment_id());

    wal.rotate()?;
    assert_eq!(u64::MAX, wal.active_fragment_id());
    wal.append(b"2")?;
    wal.prune(|id| id == first)?;
    drop(wal);

    let (wal, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(vec![b"1".to_vec(), b"2".to_vec()], recovered);
    assert_eq!(u64::MAX, wal.active_fragment_id());

    Ok(())
}

/// Flips a byte in the middle of the first occurrence of `needle` in the file
fn corrupt(path: &Path, needle: &[u8]) -> std::io::Result<()> {
    let mut bytes = std::fs::read(path)?;
    let pos = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle should be in the file");
    bytes[pos + needle.len() / 2] ^= 0xFF;
    std::fs::write(path, bytes)
}

/// Payloads of several MiB (far below the limit, but larger than any buffer)
#[test_log::test]
fn multi_megabyte_payload() -> hwal::Result<()> {
    let dir = tempdir()?;
    let payload: Vec<u8> = (0..5 * 1_024 * 1_024).map(|i| (i % 251) as u8).collect();

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(&payload)?;
        wal.append(b"small")?;
    }

    let (_, recovered) = open_and_recover(dir.path(), 0)?;
    assert_eq!(vec![payload, b"small".to_vec()], recovered);

    Ok(())
}

#[test]
fn error_display_and_source() {
    use std::error::Error as _;

    let io = hwal::Error::from(std::io::Error::other("boom"));
    assert!(io.to_string().contains("boom"));
    assert!(io.source().is_some());

    for (error, text) in [
        (hwal::Error::SequenceGap(7), "SequenceGap(7)"),
        (hwal::Error::IncompleteRecovery, "IncompleteRecovery"),
        (hwal::Error::PayloadTooLarge, "PayloadTooLarge"),
    ] {
        assert_eq!(text, error.to_string());
        assert!(error.source().is_none());
    }
}

/// A fragment that cannot be read is an error, not an empty fragment
#[test_log::test]
fn unreadable_fragment_is_an_error() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.rotate()?;
        wal.append(b"1")?;
    }

    // NOTE: A folder can be opened (on Unix), but not read
    std::fs::remove_file(dir.path().join("0.hwal"))?;
    std::fs::create_dir(dir.path().join("0.hwal"))?;

    let mut wal = Wal::builder().open(dir.path())?;
    let result = wal.recover().and_then(|recovery| {
        recovery
            .map(|record| record.map(|_| ()))
            .collect::<hwal::Result<Vec<_>>>()
    });
    assert!(matches!(result, Err(hwal::Error::Io(_))), "{result:?}");

    Ok(())
}

/// Cutting off several newer fragments also forgets them as sealed fragments
#[test_log::test]
fn cut_off_of_several_newer_fragments() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"first-record")?;
        for i in 1..4 {
            wal.rotate()?;
            wal.append(format!("record {i}").as_bytes())?;
        }
    }

    corrupt(&dir.path().join("0.hwal"), b"first-record")?;

    let (wal, recovered) = open_and_recover(dir.path(), 0)?;
    assert!(recovered.is_empty());
    assert_eq!(0, wal.active_fragment_id());
    assert_eq!(0, wal.sealed_fragment_count());
    assert_eq!(0, wal.sealed_fragment_paths().count());
    for id in 1..4 {
        assert!(!dir.path().join(format!("{id}.hwal")).exists());
    }

    Ok(())
}

/// Recovery keeps the active fragment preallocated
#[test_log::test]
fn recovery_keeps_preallocation() -> hwal::Result<()> {
    const PREALLOCATED: u64 = 4_096;

    let dir = tempdir()?;

    {
        let mut wal = Wal::builder()
            .with_preallocation_bytes(PREALLOCATED)
            .create_new(dir.path())?;
        wal.append(b"record")?;
    }

    // NOTE: E.g. copied by a tool that does not keep the zeroed tail
    let path = dir.path().join("0.hwal");
    let bytes = std::fs::read(&path)?;
    std::fs::write(&path, &bytes[..bytes.len() - 100])?;

    let (wal, recovered) = open_and_recover(dir.path(), PREALLOCATED)?;
    assert_eq!(vec![b"record".to_vec()], recovered);
    assert_eq!(PREALLOCATED, std::fs::metadata(&path)?.len());
    drop(wal);

    Ok(())
}

#[test_log::test]
fn disk_usage() -> hwal::Result<()> {
    let dir = tempdir()?;
    let mut wal = Wal::builder().create_new(dir.path())?;
    assert_eq!(0, wal.disk_usage()?);

    wal.append(&[1; 100])?;
    let first = wal.active_fragment_size();
    assert_eq!(first, wal.disk_usage()?);

    wal.rotate()?;
    wal.append(&[2; 50])?;
    wal.rotate()?;
    wal.append(&[3; 10])?;

    let sealed: u64 = wal
        .sealed_fragment_paths()
        .map(|path| std::fs::metadata(path).map(|m| m.len()))
        .sum::<std::io::Result<_>>()?;
    assert_eq!(sealed + wal.active_fragment_size(), wal.disk_usage()?);
    assert!(wal.disk_usage()? > first);

    wal.prune(|_| true)?;
    assert_eq!(wal.active_fragment_size(), wal.disk_usage()?);

    Ok(())
}

/// The first record of a newer fragment is checked against the seqno the previous fragment
/// ends with, so its corrupted payload can be skipped
#[test_log::test]
fn skip_corrupted_first_record_of_newer_fragment() -> hwal::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"zero")?;
        wal.append(b"one")?;
        wal.rotate()?;
        wal.append(b"corrupted-record")?;
        wal.append(b"three")?;
    }

    corrupt(&dir.path().join("1.hwal"), b"corrupted-record")?;

    let mut wal = Wal::builder()
        .with_recovery_mode(hwal::RecoveryMode::SkipCorrupted)
        .open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    assert_eq!(1, recovery.skipped_count());
    recovery.finish()?;

    assert_eq!(
        vec![b"zero".to_vec(), b"one".to_vec(), b"three".to_vec()],
        recovered,
    );

    Ok(())
}
