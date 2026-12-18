// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Property-based tests

use hwal::DurabilityLevel::SyncAll;
use hwal::{FragmentId, RecoveryMode, Wal};
use proptest::prelude::*;
use tempfile::tempdir;

fn recover_all(wal: &mut Wal) -> hwal::Result<Vec<(FragmentId, Vec<u8>)>> {
    let mut recovery = wal.recover()?;

    let mut recovered = Vec::new();
    for record in recovery.by_ref() {
        let record = record?;
        recovered.push((record.fragment_id(), record.payload().to_vec()));
    }
    recovery.finish()?;

    Ok(recovered)
}

/// Payloads, mostly small, sometimes around the varint boundary or larger than a page
fn payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), 0..32),
        1 => prop::collection::vec(any::<u8>(), 120..140),
        1 => prop::collection::vec(any::<u8>(), 4_000..9_000),
    ]
}

fn preallocation() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), Just(256), Just(4_096)]
}

fn mode() -> impl Strategy<Value = RecoveryMode> {
    prop_oneof![
        Just(RecoveryMode::TolerateCorruptTail),
        Just(RecoveryMode::SkipCorrupted),
    ]
}

proptest! {
    /// Whatever is appended (and rotated) is recovered, in the right fragments,
    /// and appending after recovery continues the WAL
    #[test]
    fn round_trip(
        records in prop::collection::vec((any::<bool>(), payload()), 0..40),
        preallocation_bytes in preallocation(),
        mode in mode(),
        more in prop::collection::vec(payload(), 0..4),
    ) {
        let dir = tempdir().unwrap();
        let builder = || {
            Wal::builder()
                .with_preallocation_bytes(preallocation_bytes)
                .with_recovery_mode(mode)
        };

        let mut expected = Vec::new();
        {
            let mut wal = builder().create_new(dir.path()).unwrap();

            for (rotate, payload) in &records {
                if *rotate {
                    wal.rotate().unwrap();
                }
                wal.append(payload).unwrap();
                expected.push((wal.active_fragment_id(), payload.clone()));
            }
        }

        let active_fragment_id;
        {
            let mut wal = builder().open(dir.path()).unwrap();
            prop_assert_eq!(&expected, &recover_all(&mut wal).unwrap());
            active_fragment_id = wal.active_fragment_id();

            for payload in &more {
                wal.append(payload).unwrap();
                expected.push((active_fragment_id, payload.clone()));
            }
            wal.flush(SyncAll).unwrap();
        }

        let mut wal = builder().open(dir.path()).unwrap();
        prop_assert_eq!(&expected, &recover_all(&mut wal).unwrap());

        // NOTE: Fragment IDs only grow
        prop_assert!(expected.windows(2).all(|w| w[0].0 <= w[1].0));
    }

    /// Flipping any bit of a fragment loses exactly the record it is in, and the records after
    /// it (unless corrupted records are skipped, and only the payload was hit)
    #[test]
    fn any_bit_flip_is_detected(
        payloads in prop::collection::vec(payload(), 1..12),
        preallocation_bytes in preallocation(),
        mode in mode(),
        flip in any::<prop::sample::Index>(),
        bit in 0..8u8,
    ) {
        let dir = tempdir().unwrap();
        let builder = || {
            Wal::builder()
                .with_preallocation_bytes(preallocation_bytes)
                .with_recovery_mode(mode)
        };

        // The (start, payload start, end) of every frame
        let mut frames = Vec::new();
        {
            let mut wal = builder().create_new(dir.path()).unwrap();
            for payload in &payloads {
                let start = wal.active_fragment_size();
                wal.append(payload).unwrap();
                let end = wal.active_fragment_size();
                frames.push((start, end - payload.len() as u64, end));
            }
        }

        let path = dir.path().join("0.hwal");
        let mut bytes = std::fs::read(&path).unwrap();
        let pos = flip.index(bytes.len());
        bytes[pos] ^= 1 << bit;
        std::fs::write(&path, bytes).unwrap();

        let pos = pos as u64;
        let expected: Vec<_> = match frames.iter().position(|(start, _, end)| (*start..*end).contains(&pos)) {
            // NOTE: In the (zeroed) preallocated space after the records, nothing is lost
            None => payloads.clone(),

            Some(hit) => {
                let (_, payload_start, _) = frames[hit];

                // NOTE: Without a seqno to check against, a corrupted first record of the WAL
                // cannot be told apart from garbage, so it ends the fragment
                if mode == RecoveryMode::SkipCorrupted && pos >= payload_start && hit > 0 {
                    payloads.iter().enumerate().filter(|(i, _)| *i != hit).map(|(_, p)| p.clone()).collect()
                } else {
                    payloads[..hit].to_vec()
                }
            }
        };

        let mut wal = builder().open(dir.path()).unwrap();
        let recovered: Vec<_> = recover_all(&mut wal).unwrap().into_iter().map(|(_, p)| p).collect();
        prop_assert_eq!(expected, recovered);
    }

    /// Recovery never fails or panics on garbage after the last record of the active fragment,
    /// and returns all records
    #[test]
    fn garbage_tail_is_cut_off(
        payloads in prop::collection::vec(payload(), 0..8),
        garbage in prop::collection::vec(any::<u8>(), 1..256),
        with_magic in any::<bool>(),
        mode in mode(),
    ) {
        let dir = tempdir().unwrap();
        {
            let mut wal = Wal::builder().create_new(dir.path()).unwrap();
            for payload in &payloads {
                wal.append(payload).unwrap();
            }
        }

        let path = dir.path().join("0.hwal");
        let mut bytes = std::fs::read(&path).unwrap();
        let written_len = bytes.len();
        if with_magic {
            bytes.extend(b"HW\0\0");
        }
        bytes.extend(&garbage);
        std::fs::write(&path, bytes).unwrap();

        let mut wal = Wal::builder().with_recovery_mode(mode).open(dir.path()).unwrap();
        let recovered: Vec<_> = recover_all(&mut wal).unwrap().into_iter().map(|(_, p)| p).collect();
        prop_assert_eq!(&payloads, &recovered);
        prop_assert_eq!(written_len as u64, wal.active_fragment_size());
    }
}
