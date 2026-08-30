// Copyright (C) 2023 Entropy Cryptography Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! This can generate quotes for remote attestation on confidential computing platforms using Linux's
//! [configfs-tsm](https://www.kernel.org/doc/Documentation/ABI/testing/configfs-tsm) filesystem
//! interface.
//!
//! This is designed for and tested with Intel TDX, but since the `configfs-tsm` is a platform-agnostic
//! interface, this could potentially work with other platforms such as Intel SGX, or AMD SEV.
//!
//! This crate has no dependencies and generates quotes only by reading and writing local files.
//!
//! Warning: This crate is in early stages of development and has not been audited
use std::{
    error::Error,
    fmt::{self, Display},
    fs::{create_dir, read_to_string, remove_dir, File},
    io::{ErrorKind, Read, Write},
    num::ParseIntError,
    path::PathBuf,
};

/// The path of the configfs-tsm interface
const CONFIGFS_TSM_PATH: &str = "/sys/kernel/config/tsm/report";

/// Upper bound on the number of bytes read from `outblob`.
///
/// `outblob` is a kernel-provided file whose length is not known in advance, so it is read
/// incrementally. Reading it without a bound would let a driver (or, on a non-configfs mount point,
/// any file placed there) drive this process into unbounded allocation. A TDX v4 quote is a little
/// over 4 KiB and the largest quote formats in use are well under this limit.
const MAX_QUOTE_SIZE: u64 = 64 * 1024;

/// Create a quote with given input, using the input data as quote directory name
///
/// Note that this does not check which TEE platform generated the quote. Use
/// [`create_quote_with_providers`] or [`create_tdx_quote`] when the platform matters, which is the
/// case whenever the quote is going to be verified as a specific platform's attestation.
pub fn create_quote(input: [u8; 64]) -> Result<Vec<u8>, QuoteGenerationError> {
    let quote_name = create_quote_name(&input);
    let mut quote = OpenQuote::new(&quote_name)?;
    quote.write_input(input)?;
    quote.read_output()
}

/// Same as create_quote, but check that the provider (the TEE platform) matches one of a given set
/// of values
pub fn create_quote_with_providers(
    input: [u8; 64],
    accepted_providers: Vec<&str>,
) -> Result<Vec<u8>, QuoteGenerationError> {
    let quote_name = create_quote_name(&input);
    let mut quote = OpenQuote::new(&quote_name)?;
    quote.check_provider(accepted_providers)?;
    quote.write_input(input)?;
    quote.read_output()
}

/// Convenience function for creating a quote and checking the provider is tdx_guest
pub fn create_tdx_quote(input: [u8; 64]) -> Result<Vec<u8>, QuoteGenerationError> {
    create_quote_with_providers(input, vec!["tdx_guest"])
}

/// Represents a pending quote
pub struct OpenQuote {
    /// The path of the quote files
    path: PathBuf,
    /// What generation number we expect the quote to have when reading.
    /// This is used to detect conflicts when another process modifies the quote.
    expected_generation: u32,
    /// Whether this instance created the configfs entry, as opposed to adopting one that already
    /// existed. Only an entry we created is removed again on drop.
    created_entry: bool,
}

impl OpenQuote {
    /// Create a new open quote
    ///
    /// `quote_name` becomes the name of a directory created directly under the configfs-tsm report
    /// directory, so it must be a single path component: see [`validate_quote_name`]. Rejecting
    /// anything else is what keeps a caller-supplied name from escaping the report directory - the
    /// name reaches [`PathBuf::push`], which replaces the whole path when given an absolute path and
    /// walks upwards when given `..`, so an unvalidated name would let the caller create a directory
    /// and write files anywhere the process has permission to.
    pub fn new(quote_name: &str) -> Result<Self, QuoteGenerationError> {
        validate_quote_name(quote_name)?;

        let mut quote_path = PathBuf::from(CONFIGFS_TSM_PATH);
        quote_path.push(quote_name);

        let mut created_entry = true;
        if let Err(error) = create_dir(quote_path.clone()) {
            match error.kind() {
                // If a quote with the same name has already been made, we ignore the error as we can still
                // re-use the quote. Note that the entry may belong to another process that is in the middle
                // of using it; the generation check in `read_output` is what detects that case, and the
                // entry is left in place on drop because it is not ours to remove.
                ErrorKind::AlreadyExists => created_entry = false,
                ErrorKind::NotFound => return Err(QuoteGenerationError::CannotFindTsmDir),
                ErrorKind::PermissionDenied => return Err(QuoteGenerationError::PermissionDenied),
                _ => return Err(QuoteGenerationError::IO(error)),
            }
        }

        Ok(Self {
            path: quote_path,
            expected_generation: 0,
            created_entry,
        })
    }

    /// Write input data to quote
    pub fn write_input(&mut self, input: [u8; 64]) -> Result<(), QuoteGenerationError> {
        self.update_generation()?;
        let mut inblob_path = self.path.clone();
        inblob_path.push("inblob");
        let mut inblob_file = File::create(inblob_path)?;
        inblob_file.write_all(&input)?;

        self.expected_generation += 1;
        Ok(())
    }

    /// Generate the quote
    pub fn read_output(&self) -> Result<Vec<u8>, QuoteGenerationError> {
        let mut outblob_path = self.path.clone();
        outblob_path.push("outblob");
        let outblob_file = File::open(outblob_path)?;
        let mut output = Vec::new();
        // Read at most `MAX_QUOTE_SIZE + 1` bytes so that an oversized `outblob` is reported as an
        // error rather than silently truncated, and so that a file which never reaches EOF cannot
        // exhaust memory.
        outblob_file
            .take(MAX_QUOTE_SIZE + 1)
            .read_to_end(&mut output)?;
        if output.len() as u64 > MAX_QUOTE_SIZE {
            return Err(QuoteGenerationError::QuoteTooLarge(MAX_QUOTE_SIZE));
        }

        let actual = self.read_generation()?;
        if self.expected_generation != actual {
            return Err(QuoteGenerationError::Generation(
                self.expected_generation,
                actual,
            ));
        }

        if output.is_empty() {
            return Err(QuoteGenerationError::EmptyQuote);
        }
        Ok(output)
    }

    /// Read the current generation number
    pub fn read_generation(&self) -> Result<u32, QuoteGenerationError> {
        let mut generation_path = self.path.clone();
        generation_path.push("generation");
        let mut current_generation = read_to_string(generation_path)?;
        trim_newline(&mut current_generation);
        Ok(current_generation.parse()?)
    }

    /// Check that the provider matches given accepted values
    pub fn check_provider(&self, accepted_values: Vec<&str>) -> Result<(), QuoteGenerationError> {
        let mut provider_path = self.path.clone();
        provider_path.push("provider");
        let mut provider = read_to_string(provider_path)?;
        trim_newline(&mut provider);
        if !accepted_values.contains(&provider.as_str()) {
            return Err(QuoteGenerationError::BadProvider(provider));
        }
        Ok(())
    }

    /// Update the expected generation number
    ///
    /// The write that follows is expected to bump the kernel's generation counter by exactly one, so
    /// the caller adds one to this value. A larger increment means another writer touched the same
    /// entry, which `read_output` reports as [`QuoteGenerationError::Generation`].
    fn update_generation(&mut self) -> Result<(), QuoteGenerationError> {
        self.expected_generation = self.read_generation()?;
        Ok(())
    }
}

impl Drop for OpenQuote {
    /// Removes the configfs entry this instance created.
    ///
    /// Without this, every quote leaves a directory behind under the report directory for the
    /// lifetime of the machine. Entries that were already present when [`OpenQuote::new`] ran are
    /// left alone: another process may still be using one, and removing it would destroy its input.
    /// A failure here is deliberately ignored - there is nothing a `Drop` can report, and the entry
    /// being left behind is not a correctness problem.
    fn drop(&mut self) {
        if self.created_entry {
            let _ = remove_dir(&self.path);
        }
    }
}

/// Checks that a quote name can only name a directory directly inside the configfs-tsm report
/// directory.
///
/// Accepts a non-empty name of at most 255 bytes (the kernel's `NAME_MAX`) made up of ASCII
/// alphanumerics, `-` and `_`. That excludes `/`, `\`, `.`, `..`, NUL and every other byte that
/// could be interpreted as a path separator or a traversal, and it excludes the empty name, which
/// `PathBuf::push` would silently ignore.
fn validate_quote_name(quote_name: &str) -> Result<(), QuoteGenerationError> {
    if quote_name.is_empty() || quote_name.len() > 255 {
        return Err(QuoteGenerationError::InvalidQuoteName);
    }
    if !quote_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(QuoteGenerationError::InvalidQuoteName);
    }
    Ok(())
}

/// Derive a name for the quote directory from the input data by encoding it as hex
///
/// The whole input is encoded rather than a hash of it, so that two different inputs can never share
/// a directory. The previous implementation used `DefaultHasher`, whose 64-bit output made a
/// collision - two callers writing different inputs into the same entry, and each reading back a
/// quote over the other's input - reachable, and whose value is explicitly not stable across Rust
/// releases. A 64-byte input encodes to 128 hex characters, which is within the kernel's 255-byte
/// limit on a directory name.
fn create_quote_name(input: &[u8]) -> String {
    bytes_to_hex(input)
}

fn bytes_to_hex(input: &[u8]) -> String {
    input
        .iter()
        .map(|b| format!("{:02x}", b).to_string())
        .collect::<Vec<String>>()
        .join("")
}

/// Remove a trailing newline character from a given string if present
fn trim_newline(input: &mut String) {
    if input.ends_with('\n') {
        input.pop();
        if input.ends_with('\r') {
            input.pop();
        }
    }
}

/// An error when parsing a quote
#[derive(Debug)]
pub enum QuoteGenerationError {
    Generation(u32, u32),
    IO(std::io::Error),
    ParseInt,
    BadProvider(String),
    CannotFindTsmDir,
    EmptyQuote,
    /// The given quote name is not a single, safe path component.
    InvalidQuoteName,
    /// `outblob` contained more bytes than the given limit.
    QuoteTooLarge(u64),
    /// The process is not allowed to use the configfs-tsm interface.
    PermissionDenied,
}

impl Display for QuoteGenerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuoteGenerationError::Generation(expected, actual) => f.write_str(&format!(
                "Wrong generation number - possible conflict. Expected: {} Actual: {}",
                expected, actual
            )),
            QuoteGenerationError::IO(error) => f.write_str(&error.to_string()),
            QuoteGenerationError::ParseInt => {
                f.write_str("Could not parse integer when reading generation value")
            }
            QuoteGenerationError::BadProvider(provider) => f.write_str(&format!(
                "Quote has provider which is not allowed: {}",
                provider
            )),
            QuoteGenerationError::CannotFindTsmDir => f.write_str(
                "Cannot find configfs-tsm directory - maybe your hardware does not support it",
            ),
            QuoteGenerationError::EmptyQuote => f.write_str("Empty quote. This could be an authorization issue with the quote generation socket."),
            QuoteGenerationError::InvalidQuoteName => f.write_str(
                "Invalid quote name - it must be a single path component of alphanumeric characters, '-' or '_'",
            ),
            QuoteGenerationError::QuoteTooLarge(limit) => f.write_str(&format!(
                "Quote is larger than the maximum accepted size of {} bytes",
                limit
            )),
            QuoteGenerationError::PermissionDenied => f.write_str(
                "Permission denied when accessing the configfs-tsm directory - this interface usually requires root",
            ),
        }
    }
}

impl Error for QuoteGenerationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IO(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for QuoteGenerationError {
    fn from(error: std::io::Error) -> QuoteGenerationError {
        QuoteGenerationError::IO(error)
    }
}

impl From<ParseIntError> for QuoteGenerationError {
    fn from(_: ParseIntError) -> QuoteGenerationError {
        QuoteGenerationError::ParseInt
    }
}

#[cfg(test)]
mod tests {
    use super::{create_quote_name, validate_quote_name};

    #[test]
    fn accepts_a_generated_quote_name() {
        let name = create_quote_name(&[0u8; 64]);
        assert_eq!(name.len(), 128);
        assert!(validate_quote_name(&name).is_ok());
    }

    #[test]
    fn distinct_inputs_give_distinct_names() {
        let mut other = [0u8; 64];
        other[63] = 1;
        assert_ne!(create_quote_name(&[0u8; 64]), create_quote_name(&other));
    }

    #[test]
    fn rejects_names_that_escape_the_report_directory() {
        for name in [
            "",
            ".",
            "..",
            "../../etc",
            "/etc/passwd",
            "sub/dir",
            "sub\\dir",
            "with space",
            "with\0nul",
        ] {
            assert!(
                validate_quote_name(name).is_err(),
                "expected {name:?} to be rejected"
            );
        }
        // 255 bytes is the longest name the kernel accepts; one more must be rejected.
        assert!(validate_quote_name(&"a".repeat(255)).is_ok());
        assert!(validate_quote_name(&"a".repeat(256)).is_err());
    }
}
