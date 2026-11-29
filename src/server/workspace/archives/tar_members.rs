use super::{invalid_archive, ApiError, ApiResult, ArchiveMember, MemberAttributes, MemberKind};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::SystemTime;

#[derive(Default)]
pub(super) struct Globals {
    modified: Option<SystemTime>,
}

pub(super) fn member<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    globals: &mut Globals,
    extracting: bool,
) -> ApiResult<Option<ArchiveMember>> {
    let kind = entry.header().entry_type();
    if kind.is_pax_global_extensions() {
        if let Some(fields) = entry.pax_extensions().map_err(invalid_archive)? {
            for field in fields {
                let field = field.map_err(invalid_archive)?;
                match field.key_bytes() {
                    b"mtime" => {
                        globals.modified =
                            field.value().ok().and_then(super::metadata::parse_pax_time)
                    }
                    b"size" | b"path" | b"linkpath" => {
                        return Err(invalid_archive("unsupported global layout attribute"))
                    }
                    key if key.starts_with(b"GNU.sparse.") => {
                        return Err(invalid_archive("invalid global sparse attribute"))
                    }
                    _ => (),
                }
            }
        }
        return Ok(None);
    }

    let mut sparse = SparseHeader::default();
    let mut modified = globals.modified;
    if let Some(fields) = entry.pax_extensions().map_err(invalid_archive)? {
        for field in fields {
            let field = field.map_err(invalid_archive)?;
            match field.key_bytes() {
                b"mtime" => modified = field.value().ok().and_then(super::metadata::parse_pax_time),
                key if key.starts_with(b"GNU.sparse.") => {
                    sparse.field(&key[11..], field.value_bytes())?
                }
                b"SCHILY.realsize" => return Err(invalid_archive("unsupported sparse encoding")),
                _ => (),
            }
        }
    }
    let kind = if kind.is_dir() {
        MemberKind::Directory
    } else if kind.is_file() || kind.is_gnu_sparse() {
        MemberKind::File
    } else {
        MemberKind::Special
    };
    if sparse.present && !matches!(kind, MemberKind::File) {
        return Err(bad());
    }
    let bytes = sparse
        .name
        .as_deref()
        .map(std::borrow::Cow::Borrowed)
        .unwrap_or_else(|| entry.path_bytes());
    #[cfg(unix)]
    let name = {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(&bytes))
    };
    #[cfg(not(unix))]
    let name = if extracting {
        PathBuf::from(std::str::from_utf8(&bytes).map_err(invalid_archive)?)
    } else {
        PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
    };
    let (size, sparse) = sparse.finish(entry.size())?;
    Ok(Some(ArchiveMember {
        name,
        kind,
        size,
        sparse: if extracting { sparse } else { None },
        attributes: MemberAttributes::from_tar(entry.header(), modified),
    }))
}

const MAX_EXTENTS: usize = 1_048_576;
type Extent = (u64, u64);
pub(super) struct SparseFile {
    stored: u64,
    // GNU 1.0 puts its map at the start of the data. 0.x puts it in PAX.
    extents: Option<Vec<Extent>>,
}

#[derive(Default)]
struct SparseHeader {
    present: bool,
    major: Option<u64>,
    minor: Option<u64>,
    real_size: Option<u64>,
    count: Option<u64>,
    name: Option<Vec<u8>>,
    pending_offset: Option<u64>,
    extents: Vec<Extent>,
}

fn bad() -> ApiError {
    invalid_archive("invalid or unsupported GNU sparse map")
}

fn number(value: &[u8]) -> ApiResult<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)
}

impl SparseHeader {
    fn field(&mut self, key: &[u8], value: &[u8]) -> ApiResult<()> {
        self.present = true;
        match key {
            b"major" => self.major = Some(number(value)?),
            b"minor" => self.minor = Some(number(value)?),
            b"size" | b"realsize" => self.real_size = Some(number(value)?),
            b"name" => self.name = Some(value.to_vec()),
            b"numblocks" => self.count = Some(number(value)?),
            b"offset" if self.pending_offset.is_none() => {
                self.pending_offset = Some(number(value)?)
            }
            b"numbytes" => {
                if self.extents.len() >= MAX_EXTENTS {
                    return Err(bad());
                }
                self.extents
                    .push((self.pending_offset.take().ok_or_else(bad)?, number(value)?));
            }
            b"map" if self.extents.is_empty() => {
                if !value.is_empty() {
                    let mut fields = value.split(|&b| b == b',');
                    while let Some(pos) = fields.next() {
                        if self.extents.len() >= MAX_EXTENTS {
                            return Err(bad());
                        }
                        self.extents
                            .push((number(pos)?, number(fields.next().ok_or_else(bad)?)?));
                    }
                }
            }
            _ => return Err(bad()),
        }
        Ok(())
    }

    fn finish(self, stored: u64) -> ApiResult<(u64, Option<SparseFile>)> {
        if !self.present {
            return Ok((stored, None));
        }
        let size = self.real_size.ok_or_else(bad)?;
        if self.major.is_some() != self.minor.is_some() {
            return Err(bad());
        }
        let extents = match (self.major.unwrap_or(0), self.minor.unwrap_or(0)) {
            (1, 0)
                if self.name.as_ref().is_some_and(|name| !name.is_empty())
                    && self.extents.is_empty()
                    && self.pending_offset.is_none()
                    && self.count.is_none() =>
            {
                None
            }
            (0, 0 | 1)
                if self.pending_offset.is_none()
                    && self.count.is_none_or(|n| n == self.extents.len() as u64) =>
            {
                validate_extents(&self.extents, size, stored)?;
                Some(self.extents)
            }
            _ => return Err(bad()),
        };
        Ok((size, Some(SparseFile { stored, extents })))
    }
}

fn validate_extents(extents: &[Extent], logical: u64, stored: u64) -> ApiResult<()> {
    let mut end = 0;
    let mut total = 0u64;
    for &(offset, length) in extents {
        if offset < end {
            return Err(bad());
        }
        end = offset
            .checked_add(length)
            .filter(|&n| n <= logical)
            .ok_or_else(bad)?;
        total = total.checked_add(length).ok_or_else(bad)?;
    }
    if total != stored {
        return Err(bad());
    }
    Ok(())
}

fn map_number(reader: &mut impl Read, consumed: &mut u64) -> ApiResult<u64> {
    let mut digits = [0; 20];
    for i in 0..=digits.len() {
        let mut b = [0];
        reader.read_exact(&mut b).map_err(invalid_archive)?;
        *consumed += 1;
        if b[0] == b'\n' {
            return number(&digits[..i]);
        }
        if !b[0].is_ascii_digit() || i == digits.len() {
            return Err(bad());
        }
        digits[i] = b[0];
    }
    Err(bad())
}

impl SparseFile {
    pub(super) fn write(
        self,
        source: &mut dyn Read,
        target: &mut File,
        logical: u64,
    ) -> ApiResult<()> {
        let mut reader = BufReader::new(source.take(self.stored));
        let extents = match self.extents {
            Some(extents) => extents,
            None => {
                let mut used = 0;
                let count = map_number(&mut reader, &mut used)?;
                if count > MAX_EXTENTS as u64 || count > self.stored / 4 {
                    return Err(bad());
                }
                let mut extents = Vec::new();
                for _ in 0..count {
                    extents.push((
                        map_number(&mut reader, &mut used)?,
                        map_number(&mut reader, &mut used)?,
                    ));
                }
                let padding = (512 - used % 512) % 512;
                let mut pad = [0; 512];
                reader
                    .read_exact(&mut pad[..padding as usize])
                    .map_err(invalid_archive)?;
                if pad[..padding as usize].iter().any(|&b| b != 0) {
                    return Err(bad());
                }
                validate_extents(
                    &extents,
                    logical,
                    self.stored.checked_sub(used + padding).ok_or_else(bad)?,
                )?;
                extents
            }
        };
        for (pos, length) in extents {
            if length == 0 {
                continue;
            }
            target.seek(SeekFrom::Start(pos))?;
            if io::copy(&mut (&mut reader).take(length), target)? != length {
                return Err(bad());
            }
        }
        target.set_len(logical)?;
        Ok(())
    }
}
