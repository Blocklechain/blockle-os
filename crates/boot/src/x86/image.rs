//! Finding this image's own loaded bytes.
//!
//! The measurement is over `[__image_start, __image_end)`, two symbols the
//! linker script defines around every loadable section and nothing else. The
//! comments in `link/pvh-x86_64.ld` are the other half of this module: the
//! reason those bounds can be hashed at all is that the script forces a single
//! PT_LOAD, so the range is contiguous and file-backed with no gap a loader
//! never wrote.
//!
//! ## What is in the range, and why that is the right range
//!
//! In: the PVH note, the 32-bit entry code, the long-mode trampoline, the GDT,
//! all Rust text, all read-only data — including the embedded signing seed and
//! the RFC 8554 test vectors — and `.data`.
//!
//! Out: `.bss`, which holds the page tables and the boot stack. They are
//! excluded because they are written during boot. A self-measurement that
//! covered its own stack would report a different digest depending on how deep
//! the hashing code's frame was when it read it, which is not a property of the
//! image.
//!
//! The consequence is worth stating plainly: a digest over this range says the
//! *image* is what it is. It says nothing about the page tables, which are
//! built at run time and never measured.

use core::ptr::addr_of;

extern "C" {
    /// First byte of the loaded image. Defined by the linker script.
    static __image_start: u8;
    /// One past the last loaded byte. Defined by the linker script.
    static __image_end: u8;
}

/// Where the image is and how big it is, in the loader's address space.
#[derive(Debug, Clone, Copy)]
pub struct ImageBounds {
    /// Physical (and, under the identity map this stub builds, virtual)
    /// address of the first loaded byte.
    pub base: u64,
    /// Number of loaded bytes.
    pub len: usize,
}

/// Locate this image's loaded bytes.
///
/// Returns `None` if the linker symbols are not ordered — which can only mean
/// the image was linked with a different script than the one in `link/`. A
/// bootloader that computed a negative length and hashed `usize::MAX` bytes
/// would fault somewhere in the middle of a measurement, so this is a case
/// worth having a return value for even though no correct build can reach it.
#[must_use]
pub fn bounds() -> Option<ImageBounds> {
    // These are linker-defined address symbols, not objects. `addr_of!` takes
    // their addresses without dereferencing them, which is the point and also
    // why no `unsafe` is needed: `__image_end` marks one byte past the image
    // and may not be readable at all.
    let start = addr_of!(__image_start);
    let end = addr_of!(__image_end);

    let len = (end as usize).checked_sub(start as usize)?;
    Some(ImageBounds {
        base: start as u64,
        len,
    })
}

/// The loaded image as a byte slice.
///
/// # Safety
///
/// The caller is asserting that the whole `[__image_start, __image_end)` range
/// is mapped and readable, and that nothing will write to it for the lifetime
/// of the returned slice.
///
/// Both hold in this stub by construction: the entry assembly identity-maps the
/// first 4 GiB before any Rust runs, and nothing in the boot path writes to
/// `.text`, `.rodata` or `.data`. They are assumptions rather than guarantees,
/// though, and a future stage that makes `.data` writable — a mutable static, a
/// patched vector table — must take its measurement before doing so.
#[must_use]
pub unsafe fn as_slice(bounds: ImageBounds) -> &'static [u8] {
    // SAFETY: the caller has asserted the range is mapped, readable, and will
    // not be written. `bounds` can only have come from `bounds()`, so `base`
    // is `__image_start` and `len` is a non-negative difference of two linker
    // symbols in the same section — never dangling and never wrapping.
    unsafe { core::slice::from_raw_parts(bounds.base as *const u8, bounds.len) }
}
