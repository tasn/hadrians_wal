// Copyright (c) 2026-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use std::fs::File;
use std::hash::Hasher;
use std::io::{BufReader, Read};
use std::path::Path;

use byteorder::{ReadBytesExt, LE};

use crate::builder::{NameStrategy, RecoveryMode};
use crate::checksum::ChecksummedReader;
use crate::io::CountingReader;
use crate::record::Record;
use crate::{FragmentId, SeqNo, HEADER, MAX_PAYLOAD_LEN};

/// A decoded WAL frame
pub enum Frame {
    Record(Record),

    /// The frame header is valid, but the payload is corrupted, so it was discarded
    Skipped(SeqNo),
}

pub struct FragmentReader {
    id: FragmentId,
    reader: BufReader<File>,
    highest_seqno: SeqNo,
    item_count: usize,
    last_valid_pos: u64,
    base_seqno: SeqNo,
    mode: RecoveryMode,

    /// The seqno the first record has to have, if known (from the previous fragments)
    first_seqno: Option<SeqNo>,
}

impl FragmentReader {
    pub(crate) fn new(
        path: &Path,
        id: FragmentId,
        name_strategy: &dyn NameStrategy,
        mode: RecoveryMode,
        first_seqno: Option<SeqNo>,
    ) -> crate::Result<Self> {
        let path = name_strategy.fmt(path, id);

        log::trace!("Opening fragment reader at {}", path.display());
        let file = File::open(path)?;

        Ok(Self {
            id,
            reader: BufReader::new(file),
            highest_seqno: 0,
            item_count: 0,
            last_valid_pos: 0,
            base_seqno: 0,
            mode,
            first_seqno,
        })
    }

    pub(crate) fn last_valid_pos(&self) -> u64 {
        self.last_valid_pos
    }

    pub(crate) fn get_highest_seqno(&self) -> Option<SeqNo> {
        if self.item_count == 0 {
            None
        } else {
            Some(self.highest_seqno)
        }
    }

    pub(crate) fn base_seqno(&self) -> u64 {
        self.base_seqno
    }

    pub(crate) fn id(&self) -> FragmentId {
        self.id
    }

    #[expect(clippy::too_many_lines)]
    fn decode_next_record(&mut self) -> crate::Result<Option<Frame>> {
        let mut header = [0; 4];

        let mut counter = CountingReader::new(&mut self.reader);

        // Decode header
        let mut reader = ChecksummedReader::new(&mut counter);

        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                // NOTE: If some bytes were read, the fragment ends in the middle of the magic
                if reader.into_inner().count() > 0 {
                    log::trace!(
                        "WAL fragment #{} ends at an invalid record after position {} (unexpected end of file)",
                        self.id,
                        self.last_valid_pos,
                    );
                }
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }

        // Fragments are preallocated, so the unwritten tail is zero-filled.
        if header == [0; 4] {
            return Ok(None);
        }

        if header != HEADER {
            log::trace!(
                "WAL fragment #{} ends at an invalid record after position {} (invalid record header)",
                self.id,
                self.last_valid_pos,
            );
            return Ok(None);
        }

        // NOTE: The first record of a fragment stores the absolute seqno (the base seqno),
        // the following records store the delta to the base seqno
        let seqno = if self.item_count == 0 {
            reader.read_u64::<LE>()?
        } else {
            // NOTE: The header checksum is not verified yet, so the delta may be garbage
            let Some(seqno) =
                read_u64_varint(&mut reader)?.and_then(|delta| delta.checked_add(self.base_seqno))
            else {
                log::trace!(
                    "WAL fragment #{} ends at an invalid record after position {} (seqno overflow)",
                    self.id,
                    self.last_valid_pos,
                );
                return Ok(None);
            };

            seqno
        };

        let expected_hash = reader.read_u64::<LE>()?;

        let Some(payload_len) = read_u64_varint(&mut reader)? else {
            log::trace!(
                "WAL fragment #{} ends at an invalid record after position {} (invalid payload length)",
                self.id,
                self.last_valid_pos,
            );
            return Ok(None);
        };

        #[expect(
            clippy::cast_possible_truncation,
            reason = "we purposefully only use the lower 16 bits of the hash"
        )]
        let checksum = reader.checksum() as u16;

        let counter = reader.into_inner();

        {
            let expected_header_checksum = counter.read_u16::<LE>()?;

            if checksum != expected_header_checksum {
                log::trace!(
                    "WAL fragment #{} ends at an invalid record after position {} (header checksum mismatch)",
                    self.id,
                    self.last_valid_pos,
                );
                return Ok(None);
            }
        }

        let payload_len = match usize::try_from(payload_len) {
            Ok(len) if payload_len <= MAX_PAYLOAD_LEN => len,
            _ => {
                log::trace!(
                    "WAL fragment #{} ends at an invalid record after position {} (payload length {payload_len} too large)",
                    self.id,
                    self.last_valid_pos,
                );
                return Ok(None);
            }
        };

        let mut payload = vec![0; payload_len];
        counter.read_exact(&mut payload)?;

        let mut hasher = xxhash_rust::xxh3::Xxh3Default::default();
        hasher.write(&payload);

        let payload_is_valid = hasher.digest() == expected_hash;

        if !payload_is_valid && self.mode != RecoveryMode::SkipCorrupted {
            log::trace!(
                "WAL fragment #{} ends at an invalid record after position {} (payload checksum mismatch)",
                self.id,
                self.last_valid_pos,
            );
            return Ok(None);
        }

        if !payload_is_valid {
            let expected_seqno = (self.item_count > 0)
                .then(|| self.highest_seqno + 1)
                .or(self.first_seqno);

            // NOTE: The header checksum is only 16 bits, so garbage can pass it by chance.
            // A real record with a corrupted payload still has the next seqno (the seqno is
            // covered by the header checksum), so a frame with another seqno is garbage.
            //
            // Without an expected seqno (the first record of the WAL), it cannot be told apart
            // from garbage, so it ends the fragment (`SkipCorrupted` is best effort)
            if expected_seqno != Some(seqno) {
                log::trace!(
                    "WAL fragment #{} ends at an invalid record after position {} (unexpected seqno {seqno})",
                    self.id,
                    self.last_valid_pos,
                );
                return Ok(None);
            }
        }

        if self.item_count == 0 {
            self.base_seqno = seqno;
        }

        // NOTE: Even a discarded record moves the position and seqno forward:
        // its frame is valid, so the next record starts right after it
        self.item_count += 1;
        self.highest_seqno = seqno;
        self.last_valid_pos += counter.count() as u64;

        if !payload_is_valid {
            log::trace!(
                "Discarding WAL record #{seqno} in fragment #{} (payload checksum mismatch)",
                self.id,
            );
            return Ok(Some(Frame::Skipped(seqno)));
        }

        Ok(Some(Frame::Record(Record {
            payload,
            seqno,
            fragment_id: self.id,
        })))
    }
}

/// Reads a LEB128 varint, returns `None` if it is longer than a `u64` varint can be
/// (10 bytes) or does not fit into a `u64`
///
/// NOTE: The bytes may be garbage, which `varint_rs` does not handle (it never stops reading
/// and overflows the shift)
pub fn read_u64_varint(reader: &mut impl Read) -> std::io::Result<Option<u64>> {
    let mut value = 0;

    for i in 0..10 {
        let byte = reader.read_u8()?;
        let bits = u64::from(byte & 0x7F);

        // NOTE: The 10th byte only holds the highest bit of a u64
        if i == 9 && bits > 1 {
            return Ok(None);
        }

        value |= bits << (7 * i);

        if byte & 0x80 == 0 {
            return Ok(Some(value));
        }
    }

    Ok(None)
}

impl Iterator for FragmentReader {
    type Item = crate::Result<Frame>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.decode_next_record() {
            // NOTE: The fragment ends in the middle of a record
            Err(crate::Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                log::trace!(
                    "WAL fragment #{} ends at an invalid record after position {} (unexpected end of file)",
                    self.id,
                    self.last_valid_pos,
                );
                None
            }
            result => result.transpose(),
        }
    }
}
