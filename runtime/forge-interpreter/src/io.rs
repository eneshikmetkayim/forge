//! Injectable host I/O abstraction for managed `System.Console` intrinsics.

use std::io::{self, Write};

use forge_foundation::{ForgeError, Result};

/// Platform-native line terminator matching `.NET 10 LTS` (`System.Environment.NewLine`):
/// `"\r\n"` on Windows and `"\n"` on Unix-like platforms.
pub const PLATFORM_NEWLINE: &str = if cfg!(windows) { "\r\n" } else { "\n" };

/// Host I/O sink invoked by `ForgeCLR` managed console intrinsics (`System.Console`).
///
/// Implementations decouple the `ForgeCLR` execution plane from direct OS/terminal I/O so
/// tests and differential harnesses can capture deterministic output in memory while CLI
/// runners can stream directly to standard output.
pub trait HostIo {
    /// Writes `text` to the managed standard output stream without appending a newline.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if writing fails.
    fn write_stdout(&mut self, text: &str) -> Result<()>;

    /// Writes `text` followed by [`PLATFORM_NEWLINE`] (`"\r\n"` on Windows, `"\n"` on
    /// Unix, matching `.NET 10 LTS` `System.Environment.NewLine`) to managed standard output.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if writing fails.
    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        self.write_stdout(text)?;
        self.write_stdout(PLATFORM_NEWLINE)
    }
}

/// [`HostIo`] implementation that writes directly to the process's real `stdout`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StandardHostIo;

impl StandardHostIo {
    /// Creates a new [`StandardHostIo`] sink targeting real process `stdout`.
    pub const fn new() -> Self {
        Self
    }
}

impl HostIo for StandardHostIo {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(text.as_bytes()).map_err(|err| {
            ForgeError::runtime(501, "failed writing managed output to stdout").with_source(err)
        })?;
        stdout.flush().map_err(|err| {
            ForgeError::runtime(502, "failed flushing managed stdout").with_source(err)
        })
    }
}

/// In-memory [`HostIo`] implementation that captures managed output into a [`String`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BufferedHostIo {
    stdout: String,
}

impl BufferedHostIo {
    /// Creates an empty [`BufferedHostIo`] buffer.
    pub const fn new() -> Self {
        Self {
            stdout: String::new(),
        }
    }

    /// Returns the accumulated stdout text captured so far.
    pub fn stdout(&self) -> &str {
        &self.stdout
    }

    /// Consumes the buffer and returns the captured stdout [`String`].
    pub fn into_stdout(self) -> String {
        self.stdout
    }

    /// Clears all captured output.
    pub fn clear(&mut self) {
        self.stdout.clear();
    }
}

impl HostIo for BufferedHostIo {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        self.stdout.push_str(text);
        Ok(())
    }
}

impl<T: HostIo + ?Sized> HostIo for &mut T {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        (**self).write_stdout(text)
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        (**self).write_stdout_line(text)
    }
}

impl HostIo for Box<dyn HostIo> {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        (**self).write_stdout(text)
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        (**self).write_stdout_line(text)
    }
}
