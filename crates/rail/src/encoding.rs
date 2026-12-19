//! Byte encoding helpers of the Zcash transaction format: CompactSize and a reader.

use crate::{Error, Result};

/// Appends a Bitcoin/Zcash CompactSize integer.
pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Appends a byte string with its CompactSize length.
pub fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A cursor over transaction bytes. Every read fails on truncated input.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| Error::Encoding(format!("truncated at byte {}", self.pos)))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    pub fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    /// Reads a canonical CompactSize: a value that fits a shorter form is refused.
    pub fn compact_size(&mut self) -> Result<u64> {
        let first = self.u8()?;
        let (value, min) = match first {
            0xfd => (
                u16::from_le_bytes(self.take(2)?.try_into().expect("2")) as u64,
                0xfd,
            ),
            0xfe => (
                u32::from_le_bytes(self.take(4)?.try_into().expect("4")) as u64,
                0x1_0000,
            ),
            0xff => (
                u64::from_le_bytes(self.take(8)?.try_into().expect("8")),
                0x1_0000_0000,
            ),
            n => (n as u64, 0),
        };
        if value < min {
            return Err(Error::Encoding("non-canonical CompactSize".into()));
        }
        Ok(value)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.compact_size()?;
        let n = usize::try_from(n).map_err(|_| Error::Encoding("length too large".into()))?;
        if n > 100_000 {
            return Err(Error::Encoding("byte string longer than 100000".into()));
        }
        self.take(n)
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_round_trip() {
        for n in [
            0u64,
            1,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
        ] {
            let mut out = Vec::new();
            write_compact_size(&mut out, n);
            let mut r = Reader::new(&out);
            assert_eq!(r.compact_size().unwrap(), n);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn non_canonical_compact_size_is_refused() {
        let mut r = Reader::new(&[0xfd, 0x10, 0x00]);
        assert!(r.compact_size().is_err());
    }
}
