// Utility functions for the stealer.

use std::fs;
use std::path::Path;

/// Read an entire file as UTF-8, losing invalid sequences.
pub fn read_file_lossy(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read an entire file as bytes.
pub fn read_file_bytes(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_lossy_roundtrip() {
        let dir = std::env::temp_dir();
        let path = dir.join("ake_test_read.txt");
        fs::write(&path, "héllo wörld").unwrap();
        let s = read_file_lossy(&path).unwrap();
        assert_eq!(s, "héllo wörld");
        let _ = fs::remove_file(&path);
    }
}
