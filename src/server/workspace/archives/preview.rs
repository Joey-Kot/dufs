use super::{
    invalid_archive, tar_members, ApiResult, ArchiveContents, ArchiveFormat, ArchiveMember,
    PREVIEW_PAGE_SIZE,
};
use flate2::read::MultiGzDecoder;
use headers::ETag;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_CURSORS: usize = 8;
const IDLE: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(in crate::server::workspace) struct TarPreviews(Mutex<VecDeque<Cursor>>);

impl TarPreviews {
    pub(in crate::server::workspace) fn expire(&self) {
        self.0
            .lock()
            .expect("tar previews poisoned")
            .retain(|c| c.touched.elapsed() < IDLE);
    }

    pub(super) fn page(
        &self,
        path: &Path,
        file: File,
        format: ArchiveFormat,
        offset: usize,
    ) -> ApiResult<ArchiveContents> {
        let meta = file.metadata()?;
        let tag = crate::server::extract_cache_headers(&meta).map(|(etag, _)| etag);
        let saved = {
            let mut cursors = self.0.lock().expect("tar previews poisoned");
            let pos = cursors.iter().rposition(|c| {
                c.path == path
                    && tag.is_some()
                    && c.tag == tag
                    && c.offset <= offset
                    && c.touched.elapsed() < IDLE
            });
            pos.and_then(|i| cursors.remove(i))
        };
        let mut cursor = saved.unwrap_or_else(|| Cursor {
            path: path.to_owned(),
            tag,
            reader: match format {
                ArchiveFormat::Tar => Input::Plain {
                    reader: BufReader::new(file),
                    remaining: meta.len(),
                },
                ArchiveFormat::TarGz => {
                    Input::Gzip(Box::new(MultiGzDecoder::new(BufReader::new(file))))
                }
                ArchiveFormat::Zip => unreachable!(),
            },
            globals: Default::default(),
            pending_bytes: 0,
            lookahead: None,
            offset: 0,
            touched: Instant::now(),
        });
        while cursor.offset < offset {
            if cursor.next()?.is_none() {
                break;
            }
            cursor.offset += 1;
        }
        let mut entries = Vec::new();
        while entries.len() < PREVIEW_PAGE_SIZE {
            let Some(member) = cursor.next()? else {
                break;
            };
            cursor.offset += 1;
            entries.push(member);
        }
        let next_offset = if entries.len() == PREVIEW_PAGE_SIZE {
            cursor.lookahead = cursor.next()?;
            cursor.lookahead.as_ref().map(|_| cursor.offset)
        } else {
            None
        };
        if next_offset.is_some() && cursor.tag.is_some() {
            cursor.touched = Instant::now();
            let mut cursors = self.0.lock().expect("tar previews poisoned");
            if cursors.len() == MAX_CURSORS {
                cursors.pop_front();
            }
            cursors.push_back(cursor);
        }
        Ok(ArchiveContents {
            entries,
            next_offset,
        })
    }
}

enum Input {
    Plain {
        reader: BufReader<File>,
        remaining: u64,
    },
    Gzip(Box<MultiGzDecoder<BufReader<File>>>),
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain { reader, remaining } => {
                let read = reader.read(buf)?;
                *remaining = remaining.saturating_sub(read as u64);
                Ok(read)
            }
            Self::Gzip(decoder) => decoder.read(buf),
        }
    }
}

impl Input {
    fn skip(&mut self, n: u64) -> io::Result<()> {
        if n == 0 {
            return Ok(());
        }
        match self {
            Self::Plain { reader, remaining } => {
                if n > *remaining {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                reader.seek_relative(n.try_into().map_err(io::Error::other)?)?;
                *remaining -= n;
                Ok(())
            }
            Self::Gzip(decoder) => {
                if io::copy(&mut decoder.take(n), &mut io::sink())? != n {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(())
            }
        }
    }
}

struct Cursor {
    path: PathBuf,
    tag: Option<ETag>,
    reader: Input,
    globals: tar_members::Globals,
    pending_bytes: u64,
    lookahead: Option<ArchiveMember>,
    offset: usize,
    touched: Instant,
}

impl Cursor {
    fn next(&mut self) -> ApiResult<Option<ArchiveMember>> {
        if let Some(member) = self.lookahead.take() {
            return Ok(Some(member));
        }
        loop {
            self.reader
                .skip(std::mem::take(&mut self.pending_bytes))
                .map_err(invalid_archive)?;
            let mut archive = tar::Archive::new(&mut self.reader);
            let Some(entry) = archive.entries().map_err(invalid_archive)?.next() else {
                return Ok(None);
            };
            let mut entry = entry.map_err(invalid_archive)?;
            let kind = entry.header().entry_type();
            // tar-rs has already consumed per-entry PAX and GNU map headers.
            // For old GNU sparse entries size() is logical, entry_size() is stored.
            let stored = if kind.is_gnu_sparse() {
                entry.header().entry_size().map_err(invalid_archive)?
            } else {
                entry.size()
            };
            let padding = (512 - stored % 512) % 512;
            let member = tar_members::member(&mut entry, &mut self.globals, false)?;
            self.pending_bytes = if kind.is_pax_global_extensions() {
                padding
            } else {
                stored
                    .checked_add(padding)
                    .ok_or_else(|| invalid_archive("entry too large"))?
            };
            if member.is_some() {
                return Ok(member);
            }
        }
    }
}
