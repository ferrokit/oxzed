//! Access to the MS-CFB container and its metadata stream.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};

/// Name of the metadata stream: byte 5 followed by `5haaaaqaIekzeecnWj31zxh0Nc`.
///
/// Verified unchanged on a ZED! FREE 2025.1.14 archive.
pub const METADATA_STREAM: &str = "\u{5}5haaaaqaIekzeecnWj31zxh0Nc";

/// An opened archive, with nothing decrypted.
#[derive(Debug)]
pub struct Container {
    inner: cfb::CompoundFile<File>,
}

impl Container {
    /// Opens the file at `path` as an MS-CFB container.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, [`Error::NotCfb`] when it
    /// is not a container.
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let inner = cfb::CompoundFile::open(file).map_err(Error::NotCfb)?;
        Ok(Container { inner })
    }

    /// Reads the OLEPS metadata stream.
    pub fn metadata_stream(&mut self) -> Result<Vec<u8>> {
        if !self.inner.exists(METADATA_STREAM) {
            return Err(Error::MissingMetadataStream);
        }
        let mut buf = Vec::new();
        self.inner
            .open_stream(METADATA_STREAM)?
            .read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Reads a stream by name, if it exists.
    pub fn read_stream(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        if !self.inner.exists(name) {
            return Ok(None);
        }
        let mut buf = Vec::new();
        self.inner.open_stream(name)?.read_to_end(&mut buf)?;
        Ok(Some(buf))
    }

    /// Full paths of all streams, so that the ones nested in a storage can be
    /// reached: `read_stream` needs a path, and `stream_names` only gives
    /// base names.
    #[must_use]
    pub fn stream_paths(&self) -> Vec<String> {
        self.inner
            .walk()
            .filter(cfb::Entry::is_stream)
            .map(|e| e.path().to_string_lossy().to_string())
            .collect()
    }

    /// Every storage and stream below the root, parents before children:
    /// its full path, and whether it is a stream.
    #[must_use]
    pub fn tree(&self) -> Vec<(String, bool)> {
        self.inner
            .walk()
            .filter(|e| !e.is_root())
            .map(|e| (e.path().to_string_lossy().to_string(), e.is_stream()))
            .collect()
    }

    /// Names of all streams in the container, with their sizes.
    #[must_use]
    pub fn stream_names(&self) -> Vec<(String, u64)> {
        self.inner
            .walk()
            .filter(cfb::Entry::is_stream)
            .map(|e| (e.name().to_string(), e.len()))
            .collect()
    }
}
