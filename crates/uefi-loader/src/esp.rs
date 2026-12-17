//! Optional: load the next-stage image + detached signature from the EFI System
//! Partition via the Simple File System protocol.
//!
//! This is the "real firmware" shape of locate -> verify -> hand off: the
//! payload is a file on the ESP rather than bytes compiled into the loader. It
//! is **off by default** (the `esp` feature) because the gate build is the
//! self-contained embedded path — an always-reproducible known-answer that
//! needs no files staged on a disk image. Enable it with `--features esp` to
//! exercise the file-backed path; on any error it is reported and the caller
//! falls back to the embedded RFC 8554 vector, so a missing or unreadable file
//! degrades to the known-good demo rather than to a false negative.
//!
//! Paths are read relative to the volume the loader was itself loaded from
//! (`boot::get_image_file_system`), so staging is simply: drop `payload.bin` and
//! `payload.sig` next to `EFI\BOOT\BOOTX64.EFI` on the ESP.
//!
//! Written against `uefi` 0.33's `boot::get_image_file_system(handle) ->
//! Result<FileSystem>` and `FileSystem::read(impl AsRef<Path>)`; this module is
//! only compiled with `--features esp`, so the default gate build does not
//! depend on it.

use alloc::vec::Vec;
use uefi::boot;
use uefi::fs::FileSystem;
use uefi::{cstr16, CStr16};

/// Image and detached-signature filenames on the ESP, relative to the loader's
/// own volume root.
const IMAGE_PATH: &CStr16 = cstr16!("payload.bin");
const SIGNATURE_PATH: &CStr16 = cstr16!("payload.sig");

/// Try to read `(image, signature)` from the ESP. `None` on any failure (no
/// filesystem, missing file, read error); the caller logs it and falls back to
/// the embedded vector.
#[must_use]
pub fn load() -> Option<(Vec<u8>, Vec<u8>)> {
    let handle = boot::image_handle();
    // uefi 0.33: `get_image_file_system` returns a `ScopedProtocol<
    // SimpleFileSystem>`; the ergonomic `read(path)` lives on the `fs::FileSystem`
    // wrapper, which borrows the protocol.
    let proto = boot::get_image_file_system(handle).ok()?;
    let mut fs = FileSystem::new(proto);

    let image = fs.read(IMAGE_PATH).ok()?;
    let signature = fs.read(SIGNATURE_PATH).ok()?;

    if image.is_empty() || signature.is_empty() {
        return None;
    }
    Some((image, signature))
}
