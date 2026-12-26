// DPAPI (Data Protection API) wrapper for Windows.
// Mirrors what JNA's Crypt32Util.cryptUnprotectData does in the Akemi guide.
//
// CryptUnprotectData expects a CRYPT_INTEGER_BLOB ({ pbData, cbData }) for
// both input and output, not a raw DATA_BLOB.

#[cfg(windows)]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    if data.is_empty() {
        return Err("empty data".into());
    }

    unsafe {
        let mut data = data.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            pbData: data.as_mut_ptr(),
            cbData: data.len() as u32,
        };
        let mut out_blob: CRYPT_INTEGER_BLOB = std::mem::zeroed();

        let hr = CryptUnprotectData(&in_blob, None, None, None, None, 0, &mut out_blob);

        match hr {
            Ok(()) => {
                let out = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
                let _ = GlobalFree(HGLOBAL(out_blob.pbData as *mut _));
                Ok(out)
            }
            Err(e) => Err(format!("CryptUnprotectData failed: {e}")),
        }
    }
}

/// Stub for non-Windows builds so the rest of the crate compiles.
#[cfg(not(windows))]
pub fn dpapi_unprotect(_data: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_fails() {
        assert!(dpapi_unprotect(b"").is_err());
    }
}
