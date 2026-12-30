//! Cross-platform safe positioned I/O (`pread` on Unix/Android, `seek_read` on Windows).
//!
//! Strictly avoids `memmap2` / `mmap` so removable car USB OTG or TF-card disconnects
//! return structured `std::io::Error` values instead of uncatchable `SIGBUS` crashes.

use std::fs::File;
use std::io::{self, ErrorKind};

/// Platform-safe single positioned read without modifying the file cursor on Unix.
pub fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
}

/// Reads exactly `buf.len()` bytes starting at `offset`, looping over short reads.
pub fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_at(file, offset, buf)?;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF during positioned read",
            ));
        }
        offset = offset.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "file offset overflow during read_exact_at")
        })?;
        let Some((_, rest)) = buf.split_at_mut_checked(n) else {
            return Err(io::Error::other(
                "short-read length exceeded target buffer",
            ));
        };
        buf = rest;
    }
    Ok(())
}

/// Safe random-access byte source backed either by an OS `File` (`pread`/`seek_read`)
/// or an in-memory byte slice (for fuzzing and synthetic fixtures).
pub trait RandomAccessReader {
    /// Total byte length of the underlying stream.
    fn len(&self) -> io::Result<u64>;

    /// Returns `true` when the underlying stream is empty.
    fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Reads exactly `buf.len()` bytes starting at `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl RandomAccessReader for File {
    fn len(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        read_exact_at(self, offset, buf)
    }
}

/// In-memory `RandomAccessReader` adapter over a byte slice.
#[derive(Debug, Clone, Copy)]
pub struct SliceReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceReader<'a> {
    /// Wraps a byte slice for positioned reads.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl RandomAccessReader for SliceReader<'_> {
    fn len(&self) -> io::Result<u64> {
        Ok(self.data.len() as u64)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "slice offset overflow"))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "slice range overflow"))?;
        let slice = self.data.get(start..end).ok_or_else(|| {
            io::Error::new(ErrorKind::UnexpectedEof, "slice read out of bounds")
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}
