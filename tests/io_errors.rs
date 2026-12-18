// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! I/O errors in the middle of operations
//!
//! Writes are made to fail with a file size limit (`RLIMIT_FSIZE`, the write fails with `EFBIG`
//! once the file would grow past it, much like a full disk), which is raised again afterwards,
//! like disk space that was freed. Rotating and pruning are made to fail with a read-only
//! directory.
//!
//! In every case, the WAL must not lose a record whose append (and flush) succeeded.
//!
//! NOTE: The file size limit is per process, so the tests take turns (`LOCK`)
//! and must run as a non-root user (otherwise the directory tests do nothing)

#![cfg(unix)]
#![allow(unsafe_code, clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

use hwal::DurabilityLevel::SyncAll;
use hwal::Wal;
use tempfile::tempdir;

static LOCK: Mutex<()> = Mutex::new(());

/// Limits the size files can be written to, until dropped
struct FileSizeLimit;

impl FileSizeLimit {
    /// Returns `None` if the limit cannot be raised again afterwards
    fn set(bytes: u64) -> Option<Self> {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };

        // SAFETY: Plain libc calls with valid pointers
        unsafe {
            assert_eq!(0, libc::getrlimit(libc::RLIMIT_FSIZE, &mut current));

            if current.rlim_max != libc::RLIM_INFINITY {
                return None;
            }

            // NOTE: Otherwise the process is killed when a write goes past the limit
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);

            let limit = libc::rlimit {
                rlim_cur: bytes as libc::rlim_t,
                rlim_max: libc::RLIM_INFINITY,
            };
            assert_eq!(0, libc::setrlimit(libc::RLIMIT_FSIZE, &limit));
        }

        Some(Self)
    }
}

impl Drop for FileSizeLimit {
    fn drop(&mut self) {
        let limit = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };

        // SAFETY: Plain libc call with a valid pointer
        unsafe {
            assert_eq!(0, libc::setrlimit(libc::RLIMIT_FSIZE, &limit));
        }
    }
}

/// Makes a directory read-only, until dropped
struct ReadOnlyDir<'a>(&'a Path);

impl<'a> ReadOnlyDir<'a> {
    /// Returns `None` if the directory can still be written to (e.g. as root)
    fn set(path: &'a Path) -> Option<Self> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let guard = Self(path);

        let probe = path.join("probe");
        if std::fs::File::create(&probe).is_ok() {
            std::fs::remove_file(probe).unwrap();
            return None;
        }

        Some(guard)
    }
}

impl Drop for ReadOnlyDir<'_> {
    fn drop(&mut self) {
        std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn recover_all(path: &Path) -> hwal::Result<Vec<Vec<u8>>> {
    let mut wal = Wal::builder().open(path)?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    Ok(recovered)
}

/// A large append fails halfway (part of the frame is written), then writes work again
///
/// KNOWN BUG: `append` writes the frame header and payload into the `BufWriter`. If writing
/// fails halfway (disk full, `EIO`, ...), part of the frame is already in the file (or still in
/// the write buffer), but `active_size` and the seqno are not advanced. The next `append` (and
/// `flush(SyncAll)`) succeeds and writes its frame right after the partial one. On recovery,
/// the partial frame is an invalid record, so the fragment ends there, and every record after
/// it is lost, although its append and sync succeeded.
///
/// Possible fixes:
///
/// 1. Poison the WAL: after any I/O error in `append`, `flush` or `rotate`, refuse all further
///    writes (e.g. `Error::Poisoned`), so the caller has to reopen and recover (which cuts off
///    the partial frame). Simple and safe; this is what most databases do, especially after
///    an `fsync` error, as the kernel may have dropped the dirty pages already ("fsyncgate"),
///    so retrying a failed `fsync` can wrongly succeed.
/// 2. Rewind: on a write error, drop the write buffer, truncate the active fragment back to
///    `active_size` (the end of the last complete frame) and seek there, so the WAL can go on.
///    Keeps the WAL available after transient errors (e.g. disk full), but is more complex,
///    and the rewind itself can fail; `fsync` errors should still poison (see 1.).
#[test_log::test]
#[ignore = "known bug: a failed append leaves a partial frame behind, so the records appended \
            after it are lost on recovery (see the doc comment for possible fixes)"]
fn append_after_failed_write_is_not_lost() -> hwal::Result<()> {
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;
    wal.append(b"before")?;
    wal.flush(SyncAll)?;

    let mut acknowledged = vec![b"before".to_vec()];

    {
        let Some(_limit) = FileSizeLimit::set(wal.active_fragment_size() + 1_000) else {
            return Ok(());
        };

        // NOTE: Larger than the write buffer, so it is written right away
        let result = wal.append(&[0xAB; 64 * 1_024]);
        assert!(
            result.is_err(),
            "append should fail past the file size limit"
        );
    }

    // NOTE: The WAL may refuse any further writes (that is fine), but if it accepts a record,
    // the record must be recovered
    if wal.append(b"after").is_ok() && wal.flush(SyncAll).is_ok() {
        acknowledged.push(b"after".to_vec());
    }
    drop(wal);

    assert_eq!(acknowledged, recover_all(dir.path())?);

    Ok(())
}

/// Flushing buffered records fails, then works again
#[test_log::test]
fn flush_after_failed_flush_keeps_records() -> hwal::Result<()> {
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;
    wal.append(b"before")?;
    wal.flush(SyncAll)?;

    let mut acknowledged = vec![b"before".to_vec()];

    // NOTE: Small records stay in the write buffer, so appending them works
    let buffered: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 100]).collect();
    for payload in &buffered {
        wal.append(payload)?;
    }

    {
        let Some(_limit) = FileSizeLimit::set(wal.active_fragment_size() - 500) else {
            return Ok(());
        };

        assert!(
            wal.flush(SyncAll).is_err(),
            "flush should fail past the file size limit",
        );
    }

    if wal.flush(SyncAll).is_ok() {
        acknowledged.extend(buffered);
    }

    if wal.append(b"after").is_ok() && wal.flush(SyncAll).is_ok() {
        acknowledged.push(b"after".to_vec());
    }
    drop(wal);

    assert_eq!(acknowledged, recover_all(dir.path())?);

    Ok(())
}

/// Recovery fails to restore the preallocated size, the WAL must still be recoverable
#[test_log::test]
fn failed_preallocation_during_finish_keeps_records() -> hwal::Result<()> {
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"record")?;
        wal.flush(SyncAll)?;
    }

    {
        let mut wal = Wal::builder()
            .with_preallocation_bytes(1_024 * 1_024)
            .open(dir.path())?;

        let Some(_limit) = FileSizeLimit::set(4_096) else {
            return Ok(());
        };

        let mut recovery = wal.recover()?;
        let recovered: Vec<_> = recovery
            .by_ref()
            .map(|record| record.map(|record| record.payload().to_vec()))
            .collect::<hwal::Result<_>>()?;
        assert_eq!(vec![b"record".to_vec()], recovered);

        assert!(
            recovery.finish().is_err(),
            "preallocating past the file size limit should fail",
        );
    }

    assert_eq!(vec![b"record".to_vec()], recover_all(dir.path())?);

    Ok(())
}

/// Creating the next fragment fails, the WAL stays usable, and rotating works again later
#[test_log::test]
fn rotate_failure_keeps_wal_usable() -> hwal::Result<()> {
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;
    wal.append(b"0")?;

    {
        let Some(_read_only) = ReadOnlyDir::set(dir.path()) else {
            return Ok(());
        };

        assert!(
            wal.rotate().is_err(),
            "rotate should fail in a read-only directory"
        );
        assert_eq!(0, wal.active_fragment_id());
        assert_eq!(0, wal.sealed_fragment_count());

        wal.append(b"1")?;
        wal.flush(SyncAll)?;
    }

    assert!(wal.rotate()?.is_some());
    wal.append(b"2")?;
    wal.flush(SyncAll)?;
    assert_eq!(1, wal.active_fragment_id());
    drop(wal);

    assert_eq!(
        vec![b"0".to_vec(), b"1".to_vec(), b"2".to_vec()],
        recover_all(dir.path())?,
    );

    Ok(())
}

/// Removing a fragment fails, nothing is forgotten, and pruning works again later
#[test_log::test]
fn prune_failure_keeps_wal_usable() -> hwal::Result<()> {
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;
    wal.append(b"0")?;
    wal.rotate()?;
    wal.append(b"1")?;
    wal.rotate()?;
    wal.append(b"2")?;

    {
        let Some(_read_only) = ReadOnlyDir::set(dir.path()) else {
            return Ok(());
        };

        assert!(
            wal.prune(|_| true).is_err(),
            "prune should fail in a read-only directory"
        );
        assert_eq!(2, wal.sealed_fragment_count());
    }

    wal.prune(|id| id == 0)?;
    assert_eq!(1, wal.sealed_fragment_count());
    drop(wal);

    assert_eq!(vec![b"1".to_vec(), b"2".to_vec()], recover_all(dir.path())?);

    Ok(())
}

/// Removing a newer fragment fails while recovery cuts them off, so recovery must fail
/// (and leave the WAL recoverable), instead of carrying on with a newer fragment still there
#[test_log::test]
fn cut_off_failure_fails_recovery() -> hwal::Result<()> {
    let _lock = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"first-record")?;
        wal.rotate()?;
        wal.append(b"1")?;
    }

    // NOTE: Corrupt the first record of the WAL, so the newer fragment is cut off
    let path = dir.path().join("0.hwal");
    let mut bytes = std::fs::read(&path)?;
    let pos = bytes.windows(12).position(|w| w == b"first-record").unwrap();
    bytes[pos] ^= 0xFF;
    std::fs::write(&path, bytes)?;

    {
        let Some(_read_only) = ReadOnlyDir::set(dir.path()) else {
            return Ok(());
        };

        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;
        assert_eq!(0, recovery.by_ref().count());
        assert!(recovery.finish().is_err(), "cutting off should fail");
    }

    assert!(recover_all(dir.path())?.is_empty());
    assert!(!dir.path().join("1.hwal").exists());

    Ok(())
}
