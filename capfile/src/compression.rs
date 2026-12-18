//! Compressed capture files: gzip (RFC 1952), Zstandard (RFC 8878) and LZ4
//! (the LZ4 frame format). A file's compression is recognised by its first
//! bytes, never by its name, and the decompressed bytes are read as they are
//! needed, so what is held is bounded by the record limit of [`Limits`] and,
//! for Zstandard, the frame's window, at most 128 MiB (the decoder's limit).
//! A checksum the file carries is compared with the data, and a difference is
//! an error.

use std::io::{self, Read, Write};

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use ruzstd::encoding::{compress_to_vec, CompressionLevel};

use crate::{read_full, Error, Limits, Reader};

/// How a capture file is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    /// gzip, any number of members.
    Gzip,
    /// Zstandard, any number of frames, skippable frames included.
    Zstd,
    /// LZ4, any number of frames, skippable frames included.
    Lz4,
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const LZ4_MAGIC_NUMBER: u32 = 0x184D_2204;
const SKIPPABLE: std::ops::RangeInclusive<u32> = 0x184D_2A50..=0x184D_2A5F;

/// How much a [`CompressedWriter`] gathers into one Zstandard frame.
const ZSTD_FRAME: usize = 1 << 20;

impl<'a> Reader<Box<dyn Read + 'a>> {
    /// A reader for a capture file that may be compressed, with the default
    /// [`Limits`]. [`Reader::compression`] says how it was compressed.
    pub fn open<R: Read + 'a>(src: R) -> Result<Self, Error> {
        Self::open_with_limits(src, Limits::default())
    }

    pub fn open_with_limits<R: Read + 'a>(src: R, limits: Limits) -> Result<Self, Error> {
        let (compression, src) = decompress(src)?;
        let mut reader = Reader::with_limits(src, limits)?;
        reader.compression = compression;
        Ok(reader)
    }
}

/// Recognises the compression of `src` by its first bytes and returns the
/// decompressed stream; an uncompressed stream is returned as it is.
pub fn decompress<'a, R: Read + 'a>(
    mut src: R,
) -> Result<(Compression, Box<dyn Read + 'a>), Error> {
    let mut head = [0u8; 4];
    let got = read_full(&mut src, &mut head)?;
    let compression = if got >= 2 && head[..2] == GZIP_MAGIC {
        Compression::Gzip
    } else if got == 4 && u32::from_le_bytes(head) == ZSTD_MAGIC {
        Compression::Zstd
    } else if got == 4 && u32::from_le_bytes(head) == LZ4_MAGIC_NUMBER {
        Compression::Lz4
    } else {
        Compression::None
    };
    let src = Peeked::new(head, got, src);
    let stream: Box<dyn Read + 'a> = match compression {
        Compression::None => Box::new(src),
        Compression::Gzip => Box::new(MultiGzDecoder::new(src)),
        Compression::Zstd => Box::new(Frames::new(src, ZSTD_MAGIC, zstd_frame, |d| zstd_end(*d))),
        Compression::Lz4 => Box::new(Frames::new(src, LZ4_MAGIC_NUMBER, lz4_frame, |d| {
            Ok(d.into_inner())
        })),
    };
    Ok((compression, stream))
}

/// A reader with up to four bytes already taken from it put back in front.
struct Peeked<R> {
    head: [u8; 4],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R> Peeked<R> {
    fn new(head: [u8; 4], len: usize, inner: R) -> Self {
        Peeked {
            head,
            pos: 0,
            len,
            inner,
        }
    }
}

impl<R> Peeked<R> {
    fn put_back(&mut self, head: [u8; 4]) {
        debug_assert_eq!(self.pos, self.len);
        self.head = head;
        self.pos = 0;
        self.len = 4;
    }
}

impl<R: Read> Read for Peeked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let n = buf.len().min(self.len - self.pos);
            buf[..n].copy_from_slice(&self.head[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

/// Frames one after another, each read by its own decoder, with skippable
/// frames read past. Zstandard (RFC 8878 section 3.1) and the LZ4 frame
/// format share the skippable frame: a magic number from 0x184D2A50 to
/// 0x184D2A5F, a 32-bit little-endian length, and that many bytes.
struct Frames<R: Read, D> {
    magic: u32,
    start: fn(Peeked<R>) -> io::Result<D>,
    end: fn(D) -> io::Result<Peeked<R>>,
    state: FrameState<R, D>,
}

enum FrameState<R, D> {
    Between(Peeked<R>),
    In(D),
    Done,
}

impl<R: Read, D: Read> Frames<R, D> {
    fn new(
        src: Peeked<R>,
        magic: u32,
        start: fn(Peeked<R>) -> io::Result<D>,
        end: fn(D) -> io::Result<Peeked<R>>,
    ) -> Self {
        Frames {
            magic,
            start,
            end,
            state: FrameState::Between(src),
        }
    }
}

impl<R: Read, D: Read> Read for Frames<R, D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match std::mem::replace(&mut self.state, FrameState::Done) {
                FrameState::Done => return Ok(0),
                FrameState::In(mut frame) => {
                    let n = frame.read(buf)?;
                    if n > 0 {
                        self.state = FrameState::In(frame);
                        return Ok(n);
                    }
                    self.state = FrameState::Between((self.end)(frame)?);
                }
                FrameState::Between(mut src) => {
                    let mut magic = [0u8; 4];
                    match read_full(&mut src, &mut magic)? {
                        0 => return Ok(0),
                        4 => {}
                        _ => return Err(io::ErrorKind::UnexpectedEof.into()),
                    }
                    let m = u32::from_le_bytes(magic);
                    if SKIPPABLE.contains(&m) {
                        let mut size = [0u8; 4];
                        if read_full(&mut src, &mut size)? < 4 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        let size = u64::from(u32::from_le_bytes(size));
                        if io::copy(&mut (&mut src).take(size), &mut io::sink())? < size {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        self.state = FrameState::Between(src);
                        continue;
                    }
                    if m != self.magic {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("a frame was expected; magic number {m:#010x}"),
                        ));
                    }
                    // The four bytes just read used up whatever was put back
                    // before them, so the magic number goes back in its place.
                    src.put_back(magic);
                    self.state = FrameState::In((self.start)(src)?);
                }
            }
        }
    }
}

type ZstdDecoder<R> = StreamingDecoder<Peeked<R>, FrameDecoder>;

fn zstd_frame<R: Read>(src: Peeked<R>) -> io::Result<Box<ZstdDecoder<R>>> {
    StreamingDecoder::new(src)
        .map(Box::new)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The end of a Zstandard frame. The decoder calculates the content checksum
/// (RFC 8878 section 3.1.1) and leaves the comparison to its caller.
fn zstd_end<R: Read>(decoder: ZstdDecoder<R>) -> io::Result<Peeked<R>> {
    let (src, frame) = decoder.into_parts();
    let stored = frame.get_checksum_from_data();
    if stored.is_some() && stored != frame.get_calculated_checksum() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a Zstandard frame's content checksum does not match its data",
        ));
    }
    Ok(src)
}

fn lz4_frame<R: Read>(src: Peeked<R>) -> io::Result<lz4_flex::frame::FrameDecoder<Peeked<R>>> {
    Ok(lz4_flex::frame::FrameDecoder::new(src))
}

/// Compresses what is written to it. Call [`CompressedWriter::finish`] to
/// write the end of the compressed stream; dropping it loses that end.
pub struct CompressedWriter<W: Write> {
    inner: Inner<W>,
}

enum Inner<W: Write> {
    None(W),
    Gzip(GzEncoder<W>),
    Zstd { dst: W, pending: Vec<u8> },
    Lz4(lz4_flex::frame::FrameEncoder<W>),
}

impl<W: Write> CompressedWriter<W> {
    pub fn new(dst: W, compression: Compression) -> Self {
        let inner = match compression {
            Compression::None => Inner::None(dst),
            Compression::Gzip => Inner::Gzip(GzEncoder::new(dst, flate2::Compression::default())),
            Compression::Zstd => Inner::Zstd {
                dst,
                pending: Vec::new(),
            },
            Compression::Lz4 => Inner::Lz4(lz4_flex::frame::FrameEncoder::new(dst)),
        };
        CompressedWriter { inner }
    }

    /// Writes what is pending and the end of the compressed stream, and
    /// returns the destination.
    pub fn finish(self) -> Result<W, Error> {
        match self.inner {
            Inner::None(dst) => Ok(dst),
            Inner::Gzip(enc) => Ok(enc.finish()?),
            Inner::Zstd { mut dst, pending } => {
                if !pending.is_empty() {
                    dst.write_all(&compress_to_vec(&pending[..], CompressionLevel::Fastest))?;
                }
                dst.flush()?;
                Ok(dst)
            }
            Inner::Lz4(enc) => enc.finish().map_err(|e| Error::Io(io::Error::other(e))),
        }
    }
}

impl<W: Write> Write for CompressedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            Inner::None(dst) => dst.write(buf),
            Inner::Gzip(enc) => enc.write(buf),
            Inner::Zstd { dst, pending } => {
                pending.extend_from_slice(buf);
                if pending.len() >= ZSTD_FRAME {
                    dst.write_all(&compress_to_vec(&pending[..], CompressionLevel::Fastest))?;
                    pending.clear();
                }
                Ok(buf.len())
            }
            Inner::Lz4(enc) => enc.write(buf),
        }
    }

    /// Flushes the destination. Zstandard output pending in an unfinished
    /// frame stays pending until the frame is full or the writer finishes.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            Inner::None(dst) => dst.flush(),
            Inner::Gzip(enc) => enc.flush(),
            Inner::Zstd { dst, .. } => dst.flush(),
            Inner::Lz4(enc) => enc.flush(),
        }
    }
}
