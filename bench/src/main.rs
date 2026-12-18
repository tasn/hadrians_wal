use std::path::Path;
use std::time::Instant;

use hwal::DurabilityLevel::SyncAll;
use hwal::Wal;

const ITEM_COUNT: usize = 500_000;

fn main() -> anyhow::Result<()> {
    let dir = Path::new(".data");

    if dir.try_exists()? {
        std::fs::remove_dir_all(dir)?;
    }

    std::fs::create_dir_all(dir)?;

    let payload = "ケロケロ Bonito in the place - Bonito on the mic, Kero's on the bass".as_bytes();

    {
        let start = Instant::now();
        let mut wal = Wal::builder().create_new(dir)?;

        for _ in 0..ITEM_COUNT {
            wal.append(payload)?;
        }

        wal.flush(SyncAll)?;
        println!("appended {ITEM_COUNT} records in {:?}", start.elapsed());
    }

    {
        let start = Instant::now();
        let mut wal = Wal::builder().open(dir)?;
        let mut recovery = wal.recover()?;

        let mut recovered = 0;
        for record in recovery.by_ref() {
            record?;
            recovered += 1;
        }
        recovery.finish()?;

        println!("recovered {recovered} records in {:?}", start.elapsed());
        assert_eq!(ITEM_COUNT, recovered, "should have recovered all records");
    }

    Ok(())
}
