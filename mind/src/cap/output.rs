//! The capture file a `mind cap` command writes.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use capfile::{CompressedWriter, Compression, Writer};

use crate::cli::CompressKind;

pub type Out = Writer<CompressedWriter<BufWriter<File>>>;

/// Creates the file at `path`. It may not be one of the inputs: creating it
/// would empty that input before it has been read.
pub fn create(path: &Path, inputs: &[PathBuf], compression: Compression) -> Result<Out, String> {
    if inputs.iter().any(|input| same_file(input, path)) {
        return Err(format!(
            "{}: the output is the input file; name another file",
            path.display()
        ));
    }
    let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Writer::new(CompressedWriter::new(
        BufWriter::new(file),
        compression,
    )))
}

/// Writes the end of the compressed stream and what is buffered.
pub fn close(out: Out, path: &Path) -> Result<(), String> {
    let mut file = out
        .into_inner()
        .finish()
        .map_err(|e| write_error(path, e))?;
    file.flush().map_err(|e| format!("{}: {e}", path.display()))
}

pub fn write_error(path: &Path, e: capfile::Error) -> String {
    format!("{}: {e}", path.display())
}

pub fn compression(kind: CompressKind) -> Compression {
    match kind {
        CompressKind::None => Compression::None,
        CompressKind::Gzip => Compression::Gzip,
        CompressKind::Zstd => Compression::Zstd,
        CompressKind::Lz4 => Compression::Lz4,
    }
}

/// Whether both paths lead to one regular file, through links as well.
/// False when either does not exist.
fn same_file(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (ma.dev(), ma.ino()) == (mb.dev(), mb.ino())
    }
    #[cfg(not(unix))]
    {
        matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }
}
