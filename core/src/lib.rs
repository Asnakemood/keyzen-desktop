//! Keyzen Desktop protocol core.
//!
//! The Qt front-end owns the window, network transport and settings; this crate
//! owns the protocol knowledge that must stay byte-for-byte compatible with the
//! Keyzen keyserver: query classification, HKP machine-readable index parsing,
//! ASCII armor and OpenPGP key inspection, and the WKD lookup hash.
//!
//! Everything crosses the FFI boundary as a JSON document (see
//! `include/keyzen_core.h`). The crate has no dependencies, so it builds with a
//! stock Rust toolchain on every platform the desktop app targets.

mod base64;
mod index;
mod json;
mod pgp;
mod query;
mod sha;
mod wkd;

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Safe Rust entry points used by the desktop binary. Each one returns the
/// same JSON document as the matching C ABI function.
pub fn classify_query(raw: &str) -> String {
    query::classify(raw)
}

pub fn parse_mr_index(body: &str) -> String {
    index::parse_to_json(body)
}

pub fn inspect_key(armored: &str) -> String {
    pgp::inspect_to_json(armored)
}

pub fn armor_public_key_json(data: &[u8]) -> String {
    let armored = pgp::armor_public_key(data);
    format!("{{\"ok\":true,\"armored\":{}}}", json::string(&armored))
}

pub fn wkd_hash(email: &str) -> String {
    match wkd::wkd_info(email) {
        Ok(info) => format!(
            "{{\"ok\":true,\"hash\":{},\"local\":{},\"domain\":{}}}",
            json::string(&info.hash),
            json::string(&info.local),
            json::string(&info.domain)
        ),
        Err(e) => json::error(&e),
    }
}

fn into_c_string(s: String) -> *mut c_char {
    // JSON escaping removes every NUL byte, so this fallback is unreachable in
    // practice; returning a valid error document beats unwinding across FFI.
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"internal NUL byte\"}").unwrap())
        .into_raw()
}

fn guard<F: FnOnce() -> String>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(s) => into_c_string(s),
        Err(_) => into_c_string(json::error("internal error in keyzen core")),
    }
}

unsafe fn read_str<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("null pointer".to_string());
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| "input is not valid UTF-8".to_string())
}

#[no_mangle]
pub extern "C" fn keyzen_version() -> *const c_char {
    // The literal is NUL-terminated via concat! at compile time.
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_classify_query(raw: *const c_char) -> *mut c_char {
    guard(|| match read_str(raw) {
        Ok(s) => classify_query(s),
        Err(e) => json::error(&e),
    })
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_parse_mr_index(body: *const c_char) -> *mut c_char {
    guard(|| match read_str(body) {
        Ok(s) => parse_mr_index(s),
        Err(e) => json::error(&e),
    })
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_inspect_key(armored: *const c_char) -> *mut c_char {
    guard(|| match read_str(armored) {
        Ok(s) => inspect_key(s),
        Err(e) => json::error(&e),
    })
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_armor_public_key(data: *const u8, len: usize) -> *mut c_char {
    guard(|| {
        if len > 0 && data.is_null() {
            return json::error("null pointer");
        }
        let bytes: &[u8] = if len == 0 {
            &[]
        } else {
            slice::from_raw_parts(data, len)
        };
        armor_public_key_json(bytes)
    })
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_wkd_hash(email: *const c_char) -> *mut c_char {
    guard(|| match read_str(email) {
        Ok(s) => wkd_hash(s),
        Err(e) => json::error(&e),
    })
}

#[no_mangle]
pub unsafe extern "C" fn keyzen_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constant_matches_package() {
        assert_eq!(VERSION, "0.1.0");
        let v = unsafe { CStr::from_ptr(keyzen_version()) }.to_str().unwrap();
        assert_eq!(v, "0.1.0");
    }

    #[test]
    fn ffi_roundtrip_and_free() {
        let input = CString::new("alice@keyzen.example").unwrap();
        let out = unsafe { keyzen_wkd_hash(input.as_ptr()) };
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        assert!(text.contains("\"ok\":true"));
        assert!(text.contains("\"hash\":\""));
        unsafe { keyzen_free(out) };
        unsafe { keyzen_free(std::ptr::null_mut()) };
    }

    #[test]
    fn null_inputs_become_errors() {
        let out = unsafe { keyzen_classify_query(std::ptr::null()) };
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        assert!(text.contains("\"ok\":false"));
        unsafe { keyzen_free(out) };
    }
}