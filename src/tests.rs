#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use byteorder::{WriteBytesExt, LE};
use tempfile::tempdir;
use test_log::test;
use varint_rs::VarintWriter;

use super::*;
use crate::DurabilityLevel::SyncAll;

#[test]
fn garbage_tail_is_truncated() -> crate::Result<()> {
    // NOTE: Shorter and longer than the record magic, so the tail ends
    // in the middle of the magic, or is read as an invalid record
    for garbage in [&b"abc"[..], b"garbage!"] {
        let dir = tempdir()?;

        let valid_size = {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"1")?;
            wal.append(b"2")?;
            wal.append(b"3")?;
            wal.flush(SyncAll)?;
            wal.active_fragment_size()
        };

        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(dir.path().join("0.hwal"))?;

            file.seek(SeekFrom::Start(valid_size))?;
            file.write_all(garbage)?;
            file.sync_all()?;
        }

        {
            let mut wal = Wal::builder().open(dir.path())?;
            let mut recovery = wal.recover()?;

            let mut recovered = Vec::new();

            for record in recovery.by_ref() {
                recovered.push(record?.payload().to_vec());
            }
            recovery.finish()?;

            assert_eq!(recovered, vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]);

            wal.append(b"4")?;
            wal.flush(SyncAll)?;
        }

        {
            let mut wal = Wal::builder().open(dir.path())?;
            let mut recovery = wal.recover()?;

            let mut recovered = Vec::new();

            for record in recovery.by_ref() {
                recovered.push(record?.payload().to_vec());
            }
            recovery.finish()?;

            assert_eq!(
                recovered,
                vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"4".to_vec()],
            );
        }
    }

    Ok(())
}

/// A torn (partially written) last record must not fail recovery
#[test]
fn torn_tail_record_is_truncated() -> crate::Result<()> {
    let dir = tempdir()?;

    let valid_size = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"1")?;
        wal.flush(SyncAll)?;
        let valid_size = wal.active_fragment_size();

        wal.append(b"2")?;
        valid_size
    };

    // Cut off the last byte of the second record, as if it was only partially written
    {
        let file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.set_len(file.metadata()?.len() - 1)?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();

    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    assert_eq!(vec![b"1".to_vec()], recovered);
    assert_eq!(valid_size, wal.active_fragment_size());

    Ok(())
}

/// A last record whose header was only partially written in a preallocated fragment
/// (the rest of the header is still zeros) must not fail recovery
#[test]
fn torn_tail_header_in_preallocated_fragment_is_truncated() -> crate::Result<()> {
    let dir = tempdir()?;

    let valid_size = {
        let mut wal = Wal::builder()
            .with_preallocation_bytes(4_096)
            .create_new(dir.path())?;

        wal.append(b"1")?;
        wal.flush(SyncAll)?;
        let valid_size = wal.active_fragment_size();

        wal.append(b"2")?;

        valid_size
    };

    // Only keep the magic bytes and the first seqno byte of the second record's header,
    // as if the rest never reached the disk (shrinking and regrowing zero-fills it)
    {
        let file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.set_len(valid_size + "HW\0\0".len() as u64 + 1)?;
        file.set_len(4_096)?;
        file.sync_all()?;
    }

    let mut wal = Wal::builder()
        .with_preallocation_bytes(4_096)
        .open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();

    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    assert_eq!(vec![b"1".to_vec()], recovered);
    assert_eq!(valid_size, wal.active_fragment_size());

    Ok(())
}

/// A frame with a valid header checksum but a payload length above the limit is
/// garbage, so it ends the fragment (instead of allocating the payload)
#[test]
fn too_large_payload_len_ends_fragment() -> crate::Result<()> {
    let dir = tempdir()?;

    let valid_size = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"1")?;
        wal.flush(SyncAll)?;
        wal.active_fragment_size()
    };

    // NOTE: The second record of a fragment: magic, seqno delta, payload hash, payload length
    let mut frame = HEADER.to_vec();
    frame.write_u64_varint(1)?;
    frame.write_u64::<LE>(0)?;
    frame.write_u64_varint(u64::MAX)?;

    #[expect(clippy::cast_possible_truncation)]
    let checksum = xxhash_rust::xxh3::xxh3_128(&frame) as u16;
    frame.write_u16::<LE>(checksum)?;

    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.seek(SeekFrom::Start(valid_size))?;
        file.write_all(&frame)?;
        file.sync_all()?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();

    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    assert_eq!(vec![b"1".to_vec()], recovered);
    assert_eq!(valid_size, wal.active_fragment_size());

    Ok(())
}

/// Payloads above the limit cannot be appended, because recovery would discard them
#[test]
#[cfg(target_pointer_width = "64")]
#[cfg_attr(miri, ignore = "allocates 1 GiB")]
#[expect(clippy::cast_possible_truncation)]
fn append_rejects_too_large_payload() -> crate::Result<()> {
    let dir = tempdir()?;
    let mut wal = Wal::builder().create_new(dir.path())?;

    // NOTE: Zeroed memory is mapped lazily, so this does not use 1 GiB of RAM; hopefully
    let payload = vec![0; MAX_PAYLOAD_LEN as usize + 1];

    assert!(matches!(
        wal.append(&payload),
        Err(crate::Error::PayloadTooLarge),
    ));
    assert_eq!(0, wal.active_fragment_size());

    Ok(())
}

/// Calling `finish` after recovery failed must not destroy durable records
#[test]
fn finish_after_recovery_error_keeps_data() -> crate::Result<()> {
    let dir = tempdir()?;

    let sealed_size = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"payload-one")?;
        wal.append(b"payload-two")?;
        let sealed_size = wal.active_fragment_size();
        wal.rotate()?;

        wal.append(b"payload-three")?;
        wal.flush(SyncAll)?;
        sealed_size
    };

    // Corrupt the last payload byte of the second record in the sealed fragment
    // (not the tail of the WAL, so recovery has to fail with a sequence gap)
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.seek(SeekFrom::Start(sealed_size - 1))?;
        file.write_all(b"$")?;
        file.sync_all()?;
    }

    let assert_recovery_fails = || -> crate::Result<()> {
        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        assert!(matches!(
            recovery.next(),
            Some(Ok(record)) if record.payload() == b"payload-one",
        ));
        assert!(matches!(
            recovery.next(),
            Some(Err(crate::Error::SequenceGap(1))),
        ));

        assert!(matches!(
            recovery.finish(),
            Err(crate::Error::IncompleteRecovery),
        ));

        Ok(())
    };

    assert_recovery_fails()?;

    // Recovery has to see exactly the same WAL again
    assert_recovery_fails()?;

    Ok(())
}

#[test]
fn garbage_tail_in_sealed_fragment_is_ignored() -> crate::Result<()> {
    // NOTE: Shorter and longer than the record magic, so the tail ends
    // in the middle of the magic, or is read as an invalid record
    for garbage in [&b"abc"[..], b"garbage!"] {
        let dir = tempdir()?;

        let valid_size = {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"1")?;
            wal.append(b"2")?;
            wal.append(b"3")?;
            let valid_size = wal.active_fragment_size();

            wal.rotate()?;
            wal.append(b"4")?;
            wal.flush(SyncAll)?;
            valid_size
        };

        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(dir.path().join("0.hwal"))?;

            file.seek(SeekFrom::Start(valid_size))?;
            file.write_all(garbage)?;
            file.sync_all()?;
        }

        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            recovered.push(record?.payload().to_vec());
        }
        recovery.finish()?;

        assert_eq!(
            recovered,
            vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"4".to_vec()],
        );

        let sealed_fragment = dir.path().join("0.hwal");
        assert_eq!(
            std::fs::metadata(&sealed_fragment)?.len(),
            valid_size + garbage.len() as u64,
        );
        assert!(std::fs::read(sealed_fragment)?.ends_with(garbage));
    }

    Ok(())
}

#[test]
fn wal_preallocates_fragments() -> crate::Result<()> {
    let dir = tempdir()?;

    let prealloc = 1_024;
    let builder = || Wal::builder().with_preallocation_bytes(prealloc);

    {
        let mut wal = builder().create_new(dir.path())?;

        assert_eq!(
            std::fs::metadata(dir.path().join("0.hwal"))?.len(),
            prealloc,
        );
        assert_eq!(wal.active_fragment_size(), 0);

        wal.append(b"first")?;
        wal.flush(SyncAll)?;
        assert!(wal.active_fragment_size() < prealloc);

        wal.rotate()?;

        assert_eq!(
            std::fs::metadata(dir.path().join("0.hwal"))?.len(),
            prealloc,
        );
        assert_eq!(
            std::fs::metadata(dir.path().join("1.hwal"))?.len(),
            prealloc,
        );
        assert_eq!(wal.active_fragment_size(), 0);

        wal.append(b"second")?;
        wal.flush(SyncAll)?;
    }

    {
        let mut wal = builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            recovered.push(record?.payload().to_vec());
        }
        recovery.finish()?;

        assert_eq!(recovered, [b"first".to_vec(), b"second".to_vec()]);

        assert_eq!(
            std::fs::metadata(dir.path().join("1.hwal"))?.len(),
            prealloc,
        );
    }

    Ok(())
}

/// If the first record of the WAL is corrupted, there is no seqno to check the newer
/// fragments against, so their records must not be recovered as if nothing was lost.
/// Instead, the valid records end there, and the WAL continues after them
#[test]
fn corrupted_first_record_invalidates_newer_fragments() -> crate::Result<()> {
    for mode in [
        RecoveryMode::TolerateCorruptTail,
        RecoveryMode::SkipCorrupted,
    ] {
        let dir = tempdir()?;

        let first_record_size = {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"1")?;
            let first_record_size = wal.active_fragment_size();

            wal.append(b"2")?;
            wal.rotate()?;

            wal.append(b"3")?;
            wal.flush(SyncAll)?;

            first_record_size
        };

        // Corrupt the payload of the first record of the WAL
        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(dir.path().join("0.hwal"))?;

            file.seek(SeekFrom::Start(first_record_size - 1))?;
            file.write_all(b"$")?;
            file.sync_all()?;
        }

        {
            let mut wal = Wal::builder().with_recovery_mode(mode).open(dir.path())?;
            let mut recovery = wal.recover()?;

            let mut recovered = Vec::new();

            for record in recovery.by_ref() {
                recovered.push(record?.payload().to_vec());
            }
            recovery.finish()?;

            assert_eq!(
                Vec::<Vec<u8>>::new(),
                recovered,
                "{mode:?}: records after the corrupted first record must not be recovered",
            );

            // NOTE: The newer fragment is cut off, the WAL continues in the first fragment
            assert!(!dir.path().join("1.hwal").exists());
            assert_eq!(0, wal.active_fragment_id());
            assert_eq!(0, wal.active_fragment_size());
            assert_eq!(0, wal.sealed_fragment_count());

            wal.append(b"4")?;
            wal.flush(SyncAll)?;
        }

        let mut wal = Wal::builder().with_recovery_mode(mode).open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            recovered.push(record?.payload().to_vec());
        }
        recovery.finish()?;

        assert_eq!(vec![b"4".to_vec()], recovered, "{mode:?}");
    }

    Ok(())
}

/// Check that cutting off the newer fragments is idempotent
#[test]
fn interrupted_cut_off_of_newer_fragments_is_finished() -> crate::Result<()> {
    let dir = tempdir()?;

    let first_record_size = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"1")?;
        let first_record_size = wal.active_fragment_size();

        wal.rotate()?;
        wal.append(b"2")?;

        wal.rotate()?;
        wal.append(b"3")?;
        wal.flush(SyncAll)?;

        first_record_size
    };

    // Corrupt the payload of the first record of the WAL
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.seek(SeekFrom::Start(first_record_size - 1))?;
        file.write_all(b"$")?;
        file.sync_all()?;
    }

    // NOTE: As if a crash happened during the cut off, after only one removal was durable
    std::fs::remove_file(dir.path().join("1.hwal"))?;

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    assert!(recovery.next().is_none());
    recovery.finish()?;

    assert!(!dir.path().join("2.hwal").exists());
    assert_eq!(0, wal.active_fragment_id());
    assert_eq!(0, wal.active_fragment_size());

    Ok(())
}

/// A corrupted record in the active fragment is the end of the valid records,
/// so it and everything after it is cut off
#[test]
fn checksum_mismatch_in_active_fragment_is_truncated() -> crate::Result<()> {
    let dir = tempdir()?;

    let (valid_size, corrupted_end) = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"1")?;
        let valid_size = wal.active_fragment_size();

        wal.append(b"corrupted")?;
        let corrupted_end = wal.active_fragment_size();

        wal.append(b"3")?;
        wal.flush(SyncAll)?;

        (valid_size, corrupted_end)
    };

    // Corrupt the last payload byte of the second record
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        file.seek(SeekFrom::Start(corrupted_end - 1))?;
        file.write_all(b"$")?;
        file.sync_all()?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();

    for record in recovery.by_ref() {
        recovered.push(record?.payload().to_vec());
    }
    recovery.finish()?;

    assert_eq!(vec![b"1".to_vec()], recovered);
    assert_eq!(valid_size, wal.active_fragment_size());

    // NOTE: The valid record after the corrupted one was cut off as well
    assert_eq!(
        valid_size,
        std::fs::metadata(dir.path().join("0.hwal"))?.len()
    );

    Ok(())
}

#[test]
fn wal_rotate_continue_after_recovery() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"hello world!")?;

        wal.rotate()?;
        wal.append(b"see you world!")?;
        wal.flush(SyncAll)?;
    }

    {
        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            let record = record?;

            recovered.push((
                record.fragment_id(),
                record.seqno(),
                record.payload().to_vec(),
            ));
        }

        recovery.finish()?;

        assert_eq!(
            [
                (0, 0, b"hello world!".to_vec()),
                (1, 1, b"see you world!".to_vec()),
            ],
            &*recovered,
            "should have recovered both records",
        );

        wal.append(b"1234")?;
        wal.append(b"5678")?;
        wal.flush(SyncAll)?;
    }

    {
        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            let record = record?;

            recovered.push((
                record.fragment_id(),
                record.seqno(),
                record.payload().to_vec(),
            ));
        }

        assert_eq!(
            [
                (0, 0, b"hello world!".to_vec()),
                (1, 1, b"see you world!".to_vec()),
                (1, 2, b"1234".to_vec()),
                (1, 3, b"5678".to_vec()),
            ],
            &*recovered,
            "should have recovered all records",
        );

        recovery.finish()?;
    }

    Ok(())
}

/// Recovering right after a rotation (the active fragment is still empty)
/// must continue the seqnos of the last sealed fragment
#[test]
fn recovery_with_empty_active_fragment() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.append(b"1")?;

        wal.rotate()?;
        wal.flush(SyncAll)?;
    }

    {
        let mut wal = Wal::builder().open(dir.path())?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            recovered.push(record?.payload().to_vec());
        }
        recovery.finish()?;

        assert_eq!(vec![b"0".to_vec(), b"1".to_vec()], recovered);
        assert_eq!(1, wal.active_fragment_id());
        assert_eq!(0, wal.active_fragment_size());

        wal.append(b"2")?;
        wal.flush(SyncAll)?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();

    for record in recovery.by_ref() {
        let record = record?;

        recovered.push((
            record.fragment_id(),
            record.seqno(),
            record.payload().to_vec(),
        ));
    }
    recovery.finish()?;

    assert_eq!(
        vec![
            (0, 0, b"0".to_vec()),
            (0, 1, b"1".to_vec()),
            (1, 2, b"2".to_vec()),
        ],
        recovered,
    );

    Ok(())
}

#[test]
fn wal_tracks_sealed_fragments() -> crate::Result<()> {
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;

    assert_eq!(wal.sealed_fragment_count(), 0);

    wal.append(b"first")?;
    wal.rotate()?;
    assert_eq!(wal.sealed_fragment_count(), 1);

    wal.append(b"second")?;
    wal.rotate()?;
    assert_eq!(wal.sealed_fragment_count(), 2);

    assert!(dir.path().join("0.hwal").exists());
    assert!(dir.path().join("1.hwal").exists());
    assert!(dir.path().join("2.hwal").exists());

    Ok(())
}

#[test]
fn wal_prunes_sealed_fragments_in_order() -> crate::Result<()> {
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;

    wal.append(b"0")?;
    wal.rotate()?;
    wal.append(b"1")?;
    wal.rotate()?;
    wal.append(b"2")?;
    wal.rotate()?;
    wal.append(b"3")?;
    wal.flush(SyncAll)?;

    assert_eq!(wal.sealed_fragment_count(), 3);

    // A middle fragment cannot be removed while an older fragment remains.
    wal.prune(|fragment_id| fragment_id == 1)?;
    assert_eq!(wal.sealed_fragment_count(), 3);

    wal.prune(|fragment_id| fragment_id < 2)?;
    assert_eq!(wal.sealed_fragment_count(), 1);
    assert!(!dir.path().join("0.hwal").exists());
    assert!(!dir.path().join("1.hwal").exists());
    assert!(dir.path().join("2.hwal").exists());
    assert!(dir.path().join("3.hwal").exists());

    wal.prune(|_| true)?;
    assert_eq!(wal.sealed_fragment_count(), 0);
    assert!(!dir.path().join("2.hwal").exists());
    assert!(dir.path().join("3.hwal").exists());

    Ok(())
}

#[test]
fn recovery_restores_sealed_fragments() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.rotate()?;
        wal.append(b"1")?;
        wal.rotate()?;
        wal.append(b"2")?;
        wal.flush(SyncAll)?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    for record in recovery.by_ref() {
        record?;
    }
    recovery.finish()?;

    assert_eq!(wal.sealed_fragment_count(), 2);

    wal.prune(|fragment_id| fragment_id == 0)?;
    assert_eq!(wal.sealed_fragment_count(), 1);
    assert!(!dir.path().join("0.hwal").exists());
    assert!(dir.path().join("1.hwal").exists());

    Ok(())
}

#[test]
fn recovery_reports_fragment_open_error() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;

        wal.rotate()?;
        wal.append(b"1")?;

        wal.rotate()?;
        wal.append(b"2")?;
        wal.flush(SyncAll)?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    // Remove a sealed fragment after it was listed, so opening it fails during replay
    std::fs::remove_file(dir.path().join("1.hwal"))?;

    assert!(matches!(recovery.next(), Some(Ok(record)) if record.payload() == b"0"));

    assert!(
        matches!(
            recovery.next(),
            Some(Err(crate::Error::Io(e))) if e.kind() == std::io::ErrorKind::NotFound,
        ),
        "should report the missing fragment",
    );

    assert!(recovery.next().is_none(), "replay should be fused");

    Ok(())
}

#[test]
fn wal_detects_gap_after_first_fragment_is_truncated() -> crate::Result<()> {
    let dir = tempdir()?;

    let first_fragment_size = {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"0")?;
        wal.append(b"1")?;
        let first_fragment_size = wal.active_fragment_size();

        wal.append(b"2")?;
        wal.rotate()?;

        wal.append(b"3")?;
        wal.append(b"4")?;
        wal.flush(SyncAll)?;

        first_fragment_size
    };

    // Truncate the first fragment after the second record to create a gap in the sequence numbers
    {
        let first_fragment = OpenOptions::new()
            .write(true)
            .open(dir.path().join("0.hwal"))?;

        first_fragment.set_len(first_fragment_size)?;
        first_fragment.sync_all()?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    let mut recovery = wal.recover()?;

    assert!(matches!(recovery.next(), Some(Ok(record)) if record.payload() == b"0"));
    assert!(matches!(recovery.next(), Some(Ok(record)) if record.payload() == b"1"));
    assert!(
        matches!(recovery.next(), Some(Err(crate::Error::SequenceGap(2)))),
        "should detect that record #2 is missing",
    );

    assert!(matches!(
        recovery.finish(),
        Err(crate::Error::IncompleteRecovery),
    ));

    Ok(())
}

#[test]
fn wal_lists_sealed_fragment_paths() -> crate::Result<()> {
    let dir = tempdir()?;

    let mut wal = Wal::builder().create_new(dir.path())?;
    assert_eq!(0, wal.sealed_fragment_paths().count());
    wal.append(b"0")?;

    wal.rotate()?;
    wal.append(b"1")?;

    wal.rotate()?;
    wal.append(b"2")?;

    let paths = wal.sealed_fragment_paths().collect::<Vec<_>>();
    assert_eq!(
        vec![dir.path().join("0.hwal"), dir.path().join("1.hwal")],
        paths,
        "only the sealed fragments, oldest first",
    );
    assert!(paths.iter().all(|path| path.exists()));

    wal.prune(|fragment_id| fragment_id == 0)?;
    assert_eq!(
        vec![dir.path().join("1.hwal")],
        wal.sealed_fragment_paths().collect::<Vec<_>>(),
    );

    Ok(())
}

/// Recovery with `RecoveryMode::SkipCorrupted`
mod skip_corrupted {
    use test_log::test;

    use super::*;

    /// Flips a byte inside the first occurrence of `needle` in the fragment file
    fn corrupt_bytes(path: &std::path::Path, needle: &[u8]) -> std::io::Result<()> {
        let mut bytes = std::fs::read(path)?;

        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle should be in the file");

        bytes[pos + needle.len() / 2] ^= 0xFF;
        std::fs::write(path, bytes)
    }

    /// Recovers all records, returns (seqno, payload) pairs and the number of skipped records
    #[expect(clippy::type_complexity)]
    fn recover_all(
        dir: &std::path::Path,
        mode: RecoveryMode,
    ) -> crate::Result<(Vec<(SeqNo, Vec<u8>)>, usize)> {
        let mut wal = Wal::builder().with_recovery_mode(mode).open(dir)?;
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();

        for record in recovery.by_ref() {
            let record = record?;
            recovered.push((record.seqno(), record.payload().to_vec()));
        }

        let skipped = recovery.skipped_count();
        recovery.finish()?;

        Ok((recovered, skipped))
    }

    #[test]
    fn discards_corrupted_payload_and_continues() -> crate::Result<()> {
        let dir = tempdir()?;

        {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"payload-one")?;
            wal.append(b"payload-two")?;
            wal.append(b"payload-three")?;
            wal.flush(SyncAll)?;
        }

        corrupt_bytes(&dir.path().join("0.hwal"), b"payload-two")?;

        // NOTE: The default mode stops at the corrupted record (without calling `finish`,
        // so the WAL stays intact)
        {
            let mut wal = Wal::builder().open(dir.path())?;
            let mut recovery = wal.recover()?;

            assert_eq!(b"payload-one", recovery.next().unwrap()?.payload());
            assert!(recovery.next().is_none());
        }

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;

        assert_eq!(
            vec![(0, b"payload-one".to_vec()), (2, b"payload-three".to_vec())],
            recovered,
        );
        assert_eq!(1, skipped);

        // NOTE: New records continue after the discarded one, with the next seqno
        {
            let mut wal = Wal::builder()
                .with_recovery_mode(RecoveryMode::SkipCorrupted)
                .open(dir.path())?;

            let mut recovery = wal.recover()?;

            for record in recovery.by_ref() {
                record?;
            }

            recovery.finish()?;

            wal.append(b"payload-four")?;
            wal.flush(SyncAll)?;
        }

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;
        assert_eq!(
            vec![
                (0, b"payload-one".to_vec()),
                (2, b"payload-three".to_vec()),
                (3, b"payload-four".to_vec()),
            ],
            recovered,
        );
        assert_eq!(1, skipped);

        Ok(())
    }

    /// The first record of the WAL has no expected seqno, so a corrupted one cannot be
    /// told apart from garbage that passed the header checksum: it ends the fragment
    /// instead of being skipped (`SkipCorrupted` is best effort)
    #[test]
    fn corrupted_first_record_of_wal_ends_fragment() -> crate::Result<()> {
        let dir = tempdir()?;

        {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"payload-one")?;
            wal.append(b"payload-two")?;
            wal.flush(SyncAll)?;
        }

        corrupt_bytes(&dir.path().join("0.hwal"), b"payload-one")?;

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;
        assert_eq!(Vec::<(SeqNo, Vec<u8>)>::new(), recovered);
        assert_eq!(0, skipped);
        assert_eq!(0, std::fs::metadata(dir.path().join("0.hwal"))?.len());

        Ok(())
    }

    /// A corrupted payload in a sealed fragment is discarded, recovery continues
    /// in the next fragment without a sequence gap
    #[test]
    fn discards_corrupted_payload_in_sealed_fragment() -> crate::Result<()> {
        let dir = tempdir()?;

        {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"payload-one")?;
            wal.append(b"payload-two")?;

            wal.rotate()?;
            wal.append(b"payload-three")?;
            wal.flush(SyncAll)?;
        }

        corrupt_bytes(&dir.path().join("0.hwal"), b"payload-two")?;

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;

        assert_eq!(
            vec![(0, b"payload-one".to_vec()), (2, b"payload-three".to_vec())],
            recovered,
        );
        assert_eq!(1, skipped);

        Ok(())
    }

    /// A frame with a valid header (the header checksum is only 16 bits, so garbage can
    /// pass it), a corrupted payload and an unexpected seqno is garbage, not a record
    /// to skip, so it ends the fragment
    #[test]
    fn skipped_frame_with_unexpected_seqno_ends_fragment() -> crate::Result<()> {
        let dir = tempdir()?;

        let (first_end, second_end) = {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"payload-one")?;
            let first_end = wal.active_fragment_size();

            wal.append(b"payload-two")?;
            let second_end = wal.active_fragment_size();

            wal.append(b"payload-three")?;
            wal.flush(SyncAll)?;

            (first_end, second_end)
        };

        // NOTE: Append a copy of the second record (seqno #1) with a corrupted payload
        {
            let path = dir.path().join("0.hwal");
            let mut bytes = std::fs::read(&path)?;

            #[expect(clippy::cast_possible_truncation)]
            let mut frame = bytes[first_end as usize..second_end as usize].to_vec();

            *frame.last_mut().expect("should not be empty") ^= 0xFF;
            bytes.extend_from_slice(&frame);

            std::fs::write(&path, bytes)?;
        }

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;

        assert_eq!(
            vec![
                (0, b"payload-one".to_vec()),
                (1, b"payload-two".to_vec()),
                (2, b"payload-three".to_vec()),
            ],
            recovered,
        );
        assert_eq!(0, skipped);

        Ok(())
    }

    /// The frame header tells where the next record starts, so a corrupted header
    /// cannot be skipped, it ends the fragment like in the default mode
    #[test]
    fn corrupted_header_ends_fragment() -> crate::Result<()> {
        let dir = tempdir()?;

        let first_record_size = {
            let mut wal = Wal::builder().create_new(dir.path())?;
            wal.append(b"payload-one")?;
            let size = wal.active_fragment_size();

            wal.append(b"payload-two")?;
            wal.flush(SyncAll)?;
            size
        };

        // NOTE: Corrupt the payload length of the second record, which is covered by the
        // header checksum (the byte before its 2-byte header checksum)
        {
            let path = dir.path().join("0.hwal");
            let mut bytes = std::fs::read(&path)?;

            let payload_len_pos = first_record_size as usize + "HW\0\0".len() + 1 + 8;
            bytes[payload_len_pos] ^= 0x01;

            std::fs::write(&path, bytes)?;
        }

        let mut wal = Wal::builder()
            .with_recovery_mode(RecoveryMode::SkipCorrupted)
            .open(dir.path())?;

        let mut recovery = wal.recover()?;

        assert_eq!(b"payload-one", recovery.next().unwrap()?.payload());
        assert!(recovery.next().is_none());
        recovery.finish()?;

        // NOTE: The corrupted record is cut off, so new records continue after the first one
        assert_eq!(first_record_size, wal.active_fragment_size());
        assert_eq!(
            first_record_size,
            std::fs::metadata(dir.path().join("0.hwal"))?.len(),
        );

        wal.append(b"payload-three")?;
        wal.flush(SyncAll)?;
        drop(wal);

        let (recovered, skipped) = recover_all(dir.path(), RecoveryMode::SkipCorrupted)?;
        assert_eq!(
            vec![(0, b"payload-one".to_vec()), (1, b"payload-three".to_vec())],
            recovered,
        );
        assert_eq!(0, skipped);

        Ok(())
    }
}

fn recover_all(wal: &mut Wal) -> crate::Result<Vec<Vec<u8>>> {
    let mut recovery = wal.recover()?;
    let mut out = Vec::new();
    for record in recovery.by_ref() {
        out.push(record?.payload().to_vec());
    }
    recovery.finish()?;
    Ok(out)
}

#[test]
fn garbage_tail_with_huge_seqno_delta_does_not_panic() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"a")?;
        wal.rotate()?;
        // NOTE: Fragment 1 has base seqno 1
        wal.append(b"b")?;
        wal.flush(SyncAll)?;
    }

    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("1.hwal"))?;

        file.write_all(b"HW\0\0")?;
        // u64::MAX as LEB128
        file.write_all(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01])?;
        file.write_all(&[0; 16])?;
        file.sync_all()?;
    }

    let mut wal = Wal::builder().open(dir.path())?;
    assert_eq!(recover_all(&mut wal)?, vec![b"a".to_vec(), b"b".to_vec()]);

    Ok(())
}

#[test]
fn create_new_fails_on_pruned_wal() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"a")?;
        wal.rotate()?;
        wal.append(b"b")?;
        wal.flush(SyncAll)?;
        wal.prune(|_| true)?;
    }
    assert!(!dir.path().join("0.hwal").exists());
    assert!(dir.path().join("1.hwal").exists());

    assert!(
        Wal::builder().create_new(dir.path()).is_err(),
        "create_new should fail, the folder contains a WAL",
    );

    Ok(())
}

/// Follow-up of the above: what happens to the data.
#[test]
fn create_new_on_pruned_wal_does_not_destroy_data() -> crate::Result<()> {
    let dir = tempdir()?;

    {
        let mut wal = Wal::builder().create_new(dir.path())?;
        wal.append(b"a")?;
        wal.rotate()?;
        wal.append(b"b")?;
        wal.flush(SyncAll)?;
        wal.prune(|_| true)?;
    }

    drop(Wal::builder().create_new(dir.path()));

    let mut wal = Wal::builder().open(dir.path())?;
    assert_eq!(recover_all(&mut wal)?, vec![b"b".to_vec()]);

    Ok(())
}

/// Opening an empty folder panics instead of returning an error.
#[test]
fn open_empty_folder_returns_error() -> crate::Result<()> {
    let dir = tempdir()?;
    assert!(Wal::builder().open(dir.path()).is_err());
    Ok(())
}

mod varint {
    use proptest::prelude::*;
    use varint_rs::VarintWriter;

    use crate::fragment_reader::read_u64_varint;

    proptest! {
        /// Decodes everything the writer encodes
        #[test]
        fn round_trip(value in any::<u64>(), trailing in prop::collection::vec(any::<u8>(), 0..4)) {
            let mut bytes = Vec::new();
            bytes.write_u64_varint(value).unwrap();
            let len = bytes.len();
            bytes.extend(trailing);

            let mut reader = bytes.as_slice();
            prop_assert_eq!(Some(value), read_u64_varint(&mut reader).unwrap());

            // NOTE: Stops right after the varint
            prop_assert_eq!(bytes.len() - len, reader.len());
        }

        /// Never panics on garbage, and never reads more than 10 bytes
        #[test]
        fn garbage(bytes in prop::collection::vec(any::<u8>(), 0..16)) {
            let mut reader = bytes.as_slice();

            match read_u64_varint(&mut reader) {
                Ok(_) => prop_assert!(bytes.len() - reader.len() <= 10),
                Err(error) => prop_assert_eq!(std::io::ErrorKind::UnexpectedEof, error.kind()),
            }
        }
    }

    #[test]
    fn rejects_overlong_and_overflowing() {
        // NOTE: u64::MAX is the largest 10-byte varint
        let max = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
        assert_eq!(Some(u64::MAX), read_u64_varint(&mut &max[..]).unwrap());

        let overflowing = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02];
        assert_eq!(None, read_u64_varint(&mut &overflowing[..]).unwrap());

        let overlong = [0x80; 11];
        assert_eq!(None, read_u64_varint(&mut &overlong[..]).unwrap());
    }
}
