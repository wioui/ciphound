//! A reader for messages made of numbers and sizes, as those of TLS and SSH.

/// Reads from the left, and never past the end.
#[derive(Clone, Copy)]
pub struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(taken)
    }

    pub fn number(&mut self, size: usize) -> Option<usize> {
        let bytes = self.take(size)?;
        Some(bytes.iter().fold(0, |n, byte| n << 8 | usize::from(*byte)))
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.number(2).map(|number| number as u16)
    }

    /// Content after its size, written with `size` bytes.
    pub fn sized(&mut self, size: usize) -> Option<Self> {
        let length = self.number(size)?;
        self.take(length).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_read_past_the_end() {
        let mut bytes = Bytes(&[0, 2, 7, 8, 0, 9, 1]);
        assert_eq!(bytes.sized(2).map(|content| content.0), Some(&[7, 8][..]));
        assert!(bytes.sized(2).is_none());
        assert_eq!(bytes.number(1), Some(1));
        assert_eq!(bytes.number(1), None);
        assert_eq!(Bytes(&[0xff; 2]).u16(), Some(0xffff));
    }
}
