//! Model-based fuzzer for hwal
//!
//! Runs random WAL operations (append, rotate, flush, prune, recover, write a garbage tail,
//! crash, corrupt a sealed fragment) and checks after every recovery that the recovered
//! records match an in-memory model.
//!
//! A crash is simulated by losing a random part of the data that was not synced yet, the way
//! the OS may lose it: the active fragment may end anywhere after the last synced position,
//! and any of its unsynced pages may be lost. Recovery then has to return all synced records,
//! and only records that were appended, in order.
//!
//! Usage: `cargo run --release -- [--seed <SEED>] [--runs <RUNS>] [--base-path <DIR>]`
//!
//! Every run uses its own seed (`seed + run`), so a failing run can be replayed with
//! `cargo run --release -- --seed <failing seed> --runs 1`.
//!
//! A failing run (wrong recovery result, error or panic) is written to
//! `crashes/crash-<seed>.txt`, with its configuration and all of its operations.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};

use clap::Parser;
use hwal::{DurabilityLevel, FragmentId, RecoveryMode, Wal};

const OPS_PER_RUN: usize = 1_000;

/// The WAL magic bytes, so garbage can look like the start of a record
const MAGIC: &[u8] = b"HW\0\0";

/// The page size the OS loses unsynced data in
const PAGE_SIZE: u64 = 4_096;

type Error = Box<dyn std::error::Error>;

/// A recovered (or expected) record: the fragment it is in, and its payload
type Record = (FragmentId, Vec<u8>);

#[derive(Debug)]
enum Op {
    Append(usize),
    Rotate,
    Flush(Durability),
    Recover,
    WriteGarbageTail(Vec<u8>),

    /// Prunes the sealed fragments older than the `n`-th sealed fragment (`n` modulo the
    /// number of sealed fragments + 1, so it can prune all of them)
    Prune(usize),

    /// Crashes, losing unsynced data
    Crash(CrashLoss),

    /// Crashes while rotating, after the next fragment was created, but before it was
    /// preallocated (and before the rotation returned)
    CrashDuringRotate {
        /// The size the new fragment ended up with (not preallocated, or partly)
        len: u64,
    },

    /// Flips a byte in a sealed fragment (selected by `fragment` modulo the number of sealed
    /// fragments, the byte by `pos` modulo its size)
    ///
    /// NOTE: Unlike a crash, this destroys synced data, so records may be lost.
    /// Only the last operation of a run
    CorruptSealed {
        fragment: usize,
        pos: u64,
    },
}

#[derive(Clone, Copy, Debug)]
enum Durability {
    Buffer,
    SyncData,
    SyncAll,
}

/// Which unsynced data a crash loses
///
/// Positions are chosen modulo the size of the unsynced part of the active fragment
#[derive(Debug)]
enum CrashLoss {
    /// Nothing, all of it made it to disk
    Nothing,

    /// Everything from a position on (for a preallocated fragment it becomes zeros)
    Tail(u64),

    /// Some pages (by index among the unsynced pages)
    Pages(Vec<u64>),
}

struct Config {
    preallocation_bytes: u64,
    recovery_mode: RecoveryMode,
}

impl Config {
    fn builder(&self) -> hwal::Builder {
        Wal::builder()
            .with_preallocation_bytes(self.preallocation_bytes)
            .with_recovery_mode(self.recovery_mode)
    }
}

/// What the WAL has to contain
#[derive(Default)]
struct Model {
    /// The records that have to be recovered, in order
    records: Vec<Record>,

    /// The number of records that are durable (synced)
    durable_records: usize,

    /// The size of the durable part of the active fragment
    durable_size: u64,
}

impl Model {
    fn mark_durable(&mut self, active_size: u64) {
        self.durable_records = self.records.len();
        self.durable_size = active_size;
    }
}

/// Model-based fuzzer for hwal
#[derive(Parser)]
struct Args {
    /// Seed of the first run (random if not set)
    #[arg(long)]
    seed: Option<u64>,

    /// Number of runs
    #[arg(long, default_value_t = 1_000)]
    runs: u64,

    /// Directory the reports of failing runs are written to
    #[arg(long, default_value = "./crashes")]
    crashes: PathBuf,

    /// Directory the WALs of the runs are created in (e.g. a tmpfs)
    #[arg(long, alias = "dir", default_value_os_t = std::env::temp_dir())]
    base_path: PathBuf,
}

fn main() -> Result<(), Error> {
    let args = Args::parse();

    if !args.base_path.is_dir() {
        return Err(format!("base path {} is not a directory", args.base_path.display()).into());
    }

    let seed = args.seed.unwrap_or_else(|| fastrand::u64(..));
    let runs = args.runs;

    println!(
        "seed={seed} runs={runs} ops_per_run={OPS_PER_RUN} base_path={}",
        args.base_path.display(),
    );

    for run in 0..runs {
        let run_seed = seed.wrapping_add(run);

        if let Err(report) = fuzz_run(run_seed, &args.base_path) {
            let report =
                format!("replay: cargo run --release -- --seed {run_seed} --runs 1\n{report}");

            std::fs::create_dir_all(&args.crashes)?;
            let path = args.crashes.join(format!("crash-{run_seed}.txt"));
            std::fs::write(&path, &report)?;

            eprintln!("run #{run} FAILED, report written to {}", path.display());
            eprintln!("{}", report.lines().take(6).collect::<Vec<_>>().join("\n"));
            return Err("fuzz run failed".into());
        }

        if (run + 1) % 100 == 0 {
            println!("{} runs ok", run + 1);
        }
    }

    println!("all {runs} runs ok");

    Ok(())
}

/// Runs random operations, returns a report if the run failed
fn fuzz_run(seed: u64, base_path: &Path) -> Result<(), String> {
    let mut rng = fastrand::Rng::with_seed(seed);

    let config = Config {
        preallocation_bytes: *rng.choice(&[0, 4_096, 64 * 1_024]).expect("not empty"),
        recovery_mode: if rng.bool() {
            RecoveryMode::TolerateCorruptTail
        } else {
            RecoveryMode::SkipCorrupted
        },
    };

    let mut model = Model::default();

    let mut log: Vec<Op> = Vec::new();

    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        run_ops(&mut rng, &config, base_path, &mut model, &mut log)
    }))
    .unwrap_or_else(|panic| {
        let message = panic
            .downcast_ref::<&str>()
            .map(ToString::to_string)
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Err(format!("panic: {message}").into())
    });

    result.map_err(|error| {
        let mut report = format!(
            "seed: {seed}\npreallocation_bytes: {}\nrecovery_mode: {:?}\nerror: {error}\nmodel records: {} ({} durable)\nops ({}):\n",
            config.preallocation_bytes,
            config.recovery_mode,
            model.records.len(),
            model.durable_records,
            log.len(),
        );
        for op in &log {
            let _ = writeln!(report, "  {op:?}");
        }
        report
    })
}

/// Runs the operations of one run, checking the WAL against the model after every recovery
///
/// NOTE: `log` also contains the operation that failed
fn run_ops(
    rng: &mut fastrand::Rng,
    config: &Config,
    base_path: &Path,
    model: &mut Model,
    log: &mut Vec<Op>,
) -> Result<(), Error> {
    let dir = tempfile::tempdir_in(base_path)?;

    let mut wal = config.builder().create_new(dir.path())?;

    for _ in 0..OPS_PER_RUN {
        log.push(random_op(rng));
        let op = log.last().expect("just pushed");

        match op {
            Op::Append(len) => {
                let payload: Vec<u8> = std::iter::repeat_with(|| rng.u8(..)).take(*len).collect();
                wal.append(&payload)?;
                model.records.push((wal.active_fragment_id(), payload));
            }
            Op::Rotate => {
                // NOTE: Rotating syncs the active fragment
                if wal.rotate()?.is_some() {
                    model.mark_durable(0);
                }
            }
            Op::Flush(durability) => {
                let level = match durability {
                    Durability::Buffer => DurabilityLevel::Buffer,
                    Durability::SyncData => DurabilityLevel::SyncData,
                    Durability::SyncAll => DurabilityLevel::SyncAll,
                };
                wal.flush(level)?;

                if !matches!(durability, Durability::Buffer) {
                    model.mark_durable(wal.active_fragment_size());
                }
            }
            // TODO: Known bug (see `tests/skip_corrupted.rs`): pruning can make recovery lose synced
            // records after a skipped (torn) record
            Op::Prune(_) if config.recovery_mode == RecoveryMode::SkipCorrupted => {}
            Op::Prune(n) => {
                let sealed = wal.sealed_fragment_count();
                let cutoff = wal.active_fragment_id() - sealed as u64 + (*n % (sealed + 1)) as u64;

                wal.prune(|id| id < cutoff)?;

                let before = model.records.len();
                model.records.retain(|(id, _)| *id >= cutoff);
                model.durable_records -= before - model.records.len();

                if wal
                    .sealed_fragment_paths()
                    .any(|path| fragment_id_of(&path) < cutoff || !path.exists())
                {
                    return Err("prune left a fragment older than the cutoff".into());
                }
            }
            Op::Recover => {
                let expected_size = wal.active_fragment_size();
                drop(wal);

                let (reopened, recovered) = reopen(config, dir.path())?;
                wal = reopened;
                check_exact(&recovered?, model, &wal, expected_size)?;
                model.mark_durable(wal.active_fragment_size());
            }
            Op::WriteGarbageTail(garbage) => {
                // NOTE: Garbage goes right after the last valid record of the active fragment,
                // so recovery has to cut it off again
                let expected_size = wal.active_fragment_size();
                let active_path = active_path(&wal);
                drop(wal);

                let mut file = OpenOptions::new().write(true).open(active_path)?;
                file.seek(SeekFrom::Start(expected_size))?;
                file.write_all(garbage)?;
                file.sync_all()?;
                drop(file);

                let (reopened, recovered) = reopen(config, dir.path())?;
                wal = reopened;
                check_exact(&recovered?, model, &wal, expected_size)?;
                model.mark_durable(wal.active_fragment_size());
            }
            Op::Crash(loss) => {
                let written_size = wal.active_fragment_size();
                let active_path = active_path(&wal);

                // NOTE: Dropping writes the buffered data, a part of which is then lost below
                drop(wal);

                lose_unsynced(&active_path, config, model.durable_size, written_size, loss)?;

                let (reopened, recovered) = reopen(config, dir.path())?;
                wal = reopened;
                let recovered = recovered?;

                check_after_crash(&recovered, model, config.recovery_mode)?;

                if wal.active_fragment_size() < model.durable_size
                    || wal.active_fragment_size() > written_size
                {
                    return Err(format!(
                        "active fragment size is {} after the crash, expected {}..={written_size}",
                        wal.active_fragment_size(),
                        model.durable_size,
                    )
                    .into());
                }

                model.records = recovered;
                model.mark_durable(wal.active_fragment_size());
            }
            Op::CrashDuringRotate { len } => {
                let expected_id = wal.active_fragment_id() + 1;

                // NOTE: Only crash after the active fragment was synced (as `rotate` does)
                // and is not empty (an empty one is not rotated)
                if wal.active_fragment_size() == 0 {
                    continue;
                }
                drop(wal);

                let next = dir.path().join(format!("{expected_id}.hwal"));
                let len = len % (config.preallocation_bytes + 1);
                std::fs::File::create(&next)?.set_len(len)?;

                let (reopened, recovered) = reopen(config, dir.path())?;
                wal = reopened;
                check_exact(&recovered?, model, &wal, 0)?;

                if wal.active_fragment_id() != expected_id {
                    return Err(format!(
                        "active fragment is #{}, expected #{expected_id}",
                        wal.active_fragment_id(),
                    )
                    .into());
                }

                model.mark_durable(0);
            }
            Op::CorruptSealed { .. } => unreachable!("only the last operation of a run"),
        }
    }

    wal.flush(DurabilityLevel::SyncAll)?;

    // NOTE: Corrupting synced data voids the durability guarantees for the rest of the run
    // (e.g. once the corrupted fragment is the oldest one, recovery cuts off the newer ones),
    // so it can only be the last operation
    if rng.bool() {
        let op = Op::CorruptSealed {
            fragment: rng.usize(..),
            pos: rng.u64(..),
        };
        log.push(op);
        let Some(Op::CorruptSealed { fragment, pos }) = log.last() else {
            unreachable!("just pushed");
        };

        corrupt_sealed(wal, config, model, *fragment, *pos)?;
    }

    Ok(())
}

/// Flips a byte in a sealed fragment, and checks that recovery either detects the lost
/// records, or only returns records that were appended
fn corrupt_sealed(
    wal: Wal,
    config: &Config,
    model: &Model,
    fragment: usize,
    pos: u64,
) -> Result<(), Error> {
    let sealed: Vec<PathBuf> = wal.sealed_fragment_paths().collect();
    if sealed.is_empty() {
        return Ok(());
    }
    let path = &sealed[fragment % sealed.len()];
    let dir = wal.path().to_path_buf();
    drop(wal);

    let mut bytes = std::fs::read(path)?;
    if bytes.is_empty() {
        return Err(format!("sealed fragment {} is empty", path.display()).into());
    }
    let pos = (pos % bytes.len() as u64) as usize;
    bytes[pos] ^= 1 << (pos % 8);
    std::fs::write(path, bytes)?;

    let (_wal, recovered) = reopen(config, &dir)?;

    match recovered {
        Ok(recovered) => check_after_corruption(&recovered, model, config.recovery_mode),

        // NOTE: Records in the middle of the WAL were lost, recovery has to refuse to continue
        Err(error) if is_sequence_gap(&*error) => Ok(()),

        Err(error) => Err(error),
    }
}

fn random_op(rng: &mut fastrand::Rng) -> Op {
    match rng.u8(..100) {
        0..55 => {
            // NOTE: Mostly small records, sometimes records that span several pages
            let len = if rng.u8(..10) == 0 {
                rng.usize(..20_000)
            } else {
                rng.usize(..64)
            };
            Op::Append(len)
        }
        55..67 => Op::Rotate,
        67..72 => Op::Flush(
            *rng.choice(&[
                Durability::Buffer,
                Durability::SyncData,
                Durability::SyncAll,
            ])
            .expect("not empty"),
        ),
        72..75 => Op::Prune(rng.usize(..)),
        75..82 => Op::Recover,
        82..88 => {
            let len = rng.usize(1..64);
            let mut garbage: Vec<u8> = std::iter::repeat_with(|| rng.u8(..)).take(len).collect();

            // NOTE: Sometimes start with the magic, so the garbage looks like a record header
            if rng.bool() {
                garbage.splice(0..0, MAGIC.iter().copied());
            }

            Op::WriteGarbageTail(garbage)
        }
        88..96 => Op::Crash(match rng.u8(..3) {
            0 => CrashLoss::Nothing,
            1 => CrashLoss::Tail(rng.u64(..)),
            _ => {
                let count = rng.usize(1..4);
                CrashLoss::Pages(std::iter::repeat_with(|| rng.u64(..)).take(count).collect())
            }
        }),
        _ => Op::CrashDuringRotate { len: rng.u64(..) },
    }
}

fn active_path(wal: &Wal) -> PathBuf {
    wal.path()
        .join(format!("{}.hwal", wal.active_fragment_id()))
}

fn fragment_id_of(path: &Path) -> FragmentId {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.parse().ok())
        .expect("fragment should have a numeric name")
}

fn is_sequence_gap(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<hwal::Error>(),
        Some(hwal::Error::SequenceGap(_)),
    )
}

/// Loses a part of the unsynced data of the active fragment (`durable_size..written_size`)
fn lose_unsynced(
    path: &Path,
    config: &Config,
    durable_size: u64,
    written_size: u64,
    loss: &CrashLoss,
) -> Result<(), Error> {
    let unsynced = written_size - durable_size;
    if unsynced == 0 {
        return Ok(());
    }

    let mut bytes = std::fs::read(path)?;

    // NOTE: Lost data reads as zeros (it was never written), unless the file ends before it
    let mut zero = |from: u64, to: u64| {
        let to = to.min(bytes.len() as u64);
        if from < to {
            bytes[from as usize..to as usize].fill(0);
        }
    };

    match loss {
        CrashLoss::Nothing => {}
        CrashLoss::Tail(pos) => {
            let from = durable_size + pos % (unsynced + 1);

            if config.preallocation_bytes == 0 || from >= config.preallocation_bytes {
                // NOTE: The file was extended by the writes, so it ends where the data was lost
                bytes.truncate(from as usize);
            } else {
                zero(from, written_size);
            }
        }
        CrashLoss::Pages(pages) => {
            let first_page = durable_size / PAGE_SIZE;
            let page_count = (written_size - 1) / PAGE_SIZE - first_page + 1;

            for page in pages {
                let page = first_page + page % page_count;

                // NOTE: The synced part of the first page is not lost
                zero((page * PAGE_SIZE).max(durable_size), (page + 1) * PAGE_SIZE);
            }
        }
    }

    std::fs::write(path, bytes)?;

    Ok(())
}

/// Reopens and recovers the WAL
fn reopen(config: &Config, path: &Path) -> Result<(Wal, Result<Vec<Record>, Error>), Error> {
    let mut wal = config.builder().open(path)?;

    let result = (|| {
        let mut recovery = wal.recover()?;

        let mut recovered = Vec::new();
        for record in recovery.by_ref() {
            let record = record?;
            recovered.push((record.fragment_id(), record.payload().to_vec()));
        }
        recovery.finish()?;

        Ok(recovered)
    })();

    Ok((wal, result))
}

/// Checks that recovery returned exactly the model (nothing was lost)
fn check_exact(
    recovered: &[Record],
    model: &Model,
    wal: &Wal,
    expected_size: u64,
) -> Result<(), Error> {
    if recovered.len() != model.records.len() {
        return Err(format!(
            "recovered {} records, expected {}",
            recovered.len(),
            model.records.len(),
        )
        .into());
    }

    if let Some(idx) = recovered
        .iter()
        .zip(&model.records)
        .position(|(a, b)| a != b)
    {
        return Err(format!("record #{idx} differs from the model").into());
    }

    if wal.active_fragment_size() != expected_size {
        return Err(format!(
            "active fragment size is {}, expected {expected_size}",
            wal.active_fragment_size(),
        )
        .into());
    }

    Ok(())
}

/// Checks that recovery returned all durable records, and otherwise only records that were
/// appended: a prefix of the model, or (if corrupted records are skipped) an ordered subset
fn check_after_crash(recovered: &[Record], model: &Model, mode: RecoveryMode) -> Result<(), Error> {
    let durable = &model.records[..model.durable_records];

    if recovered.len() < durable.len() {
        return Err(format!(
            "recovered {} records after the crash, but {} were durable",
            recovered.len(),
            durable.len(),
        )
        .into());
    }

    if let Some(idx) = recovered.iter().zip(durable).position(|(a, b)| a != b) {
        return Err(format!("durable record #{idx} differs from the model after the crash").into());
    }

    check_subset(
        &recovered[durable.len()..],
        &model.records[durable.len()..],
        mode,
    )
    .map_err(|error| format!("{error} (after the crash)").into())
}

/// Checks that recovery returned only records that were appended: a prefix of the model,
/// or (if corrupted records are skipped) an ordered subset
fn check_after_corruption(
    recovered: &[Record],
    model: &Model,
    mode: RecoveryMode,
) -> Result<(), Error> {
    check_subset(recovered, &model.records, mode)
        .map_err(|error| format!("{error} (after corrupting a sealed fragment)").into())
}

fn check_subset(
    recovered: &[Record],
    expected: &[Record],
    mode: RecoveryMode,
) -> Result<(), String> {
    match mode {
        RecoveryMode::TolerateCorruptTail => {
            if recovered.len() > expected.len() || recovered != &expected[..recovered.len()] {
                return Err("recovered records are not a prefix of the model".into());
            }
        }
        RecoveryMode::SkipCorrupted => {
            let mut expected = expected.iter();

            for (idx, record) in recovered.iter().enumerate() {
                if !expected.any(|e| e == record) {
                    return Err(format!(
                        "recovered record #{idx} is not in the model (or out of order)"
                    ));
                }
            }
        }
    }

    Ok(())
}
