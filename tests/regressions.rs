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
