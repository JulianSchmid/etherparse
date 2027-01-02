//! `ArpPacket::read` must only hand initialized memory to the reader.
//! Meaningful under Miri (`cargo +nightly miri test --test arp_read_uninit`).
use etherparse::ArpPacket;
use std::io::{Cursor, Read, Seek, SeekFrom};

/// A reader written in safe code that looks at the buffer before filling it.
struct Peek(Cursor<Vec<u8>>);

impl Read for Peek {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let sum: u32 = buf.iter().map(|&b| b as u32).sum();
        std::hint::black_box(sum);
        self.0.read(buf)
    }
}

impl Seek for Peek {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

#[test]
fn read_does_not_expose_uninitialized_memory() {
    let bytes = ArpPacket::new(
        etherparse::ArpHardwareId::ETHERNET,
        etherparse::EtherType::IPV4,
        etherparse::ArpOperation::REQUEST,
        &[1, 2, 3, 4, 5, 6],
        &[7, 8, 9, 10],
        &[11, 12, 13, 14, 15, 16],
        &[17, 18, 19, 20],
    )
    .unwrap()
    .to_bytes();
    let mut r = Peek(Cursor::new(bytes.to_vec()));
    let p = ArpPacket::read(&mut r).unwrap();
    assert_eq!(p.sender_hw_addr(), &[1, 2, 3, 4, 5, 6]);
}
