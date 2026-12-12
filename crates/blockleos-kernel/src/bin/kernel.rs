//! # blockle-kernel — the BlockleOS Phase-4 kernel, as a bootable x86-64 image
//!
//! `qemu-system-x86_64 -kernel` this file's build output and it will, under the
//! proven PVH handover from `crates/boot`:
//!
//! 1. enter at `_blockle_start32` (32-bit protected mode), reach 64-bit Rust
//!    via `blockle_boot::arch`, and call [`blockle_boot_main`];
//! 2. bring up the COM1 16550 UART as the kernel console;
//! 3. print the honesty preamble and the build banner;
//! 4. SHA-256-measure its own loaded bytes and report the digest;
//! 5. install a minimal IDT (a CPU fault becomes a printed failure, not a
//!    triple fault) and re-protect the image `W^X`;
//! 6. run `kmain`: initialise the frame allocator from the boot memory map,
//!    then load a post-quantum-verified module through the one gate — accept a
//!    correctly ML-DSA-44-signed module and run its `init`, and refuse every
//!    negative control;
//! 7. print `RESULT=PASS`/`RESULT=FAIL` and the `END` sentinel, and exit QEMU.
//!
//! The UEFI end-state (Phase 3's deferred step) is the same `kmain` reached
//! through [`blockle_kernel_uefi_main`], which a loader jumps to after
//! `ExitBootServices`, passing a `KernelBootInfo` in place of `hvm_start_info`.
//!
//! ## Reference / emulated
//!
//! Under QEMU-TCG this establishes **functional correctness and size only** —
//! no cycle, wall-clock, or energy figure is produced or implied. There is no
//! hardware root of trust: the module signing key is a development key derived
//! in-image, and nothing measured this image before it ran. `W^X`/NX are
//! configured and exercised, not enforced. See the crate docs and
//! `docs/phase4-kernel.md`.

#![no_std]
#![no_main]
// The same no-panic contract as the library and `crates/boot`.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]
#![deny(unsafe_op_in_unsafe_fn)]

// This image is a bare-metal x86-64 PVH/UEFI kernel. Building it for anything
// else produces something that cannot run, so say so at compile time.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
compile_error!(
    "blockle-kernel is an x86-64 bare-metal image. \
     Build it with --target x86_64-unknown-none; see crates/blockleos-kernel/Makefile."
);

use blockleos_kernel::boot_info::{
    decode_memmap, BootInfo, BootSource, KernelBootInfo, KERNEL_BOOT_INFO_MAGIC, MAX_REGIONS,
};
use blockleos_kernel::hw::console::{
    self, write_dec_u64, write_hex, write_hex_u64, write_line, write_str, Sink, Uart16550,
};
use blockleos_kernel::hw::{idt, kmain, paging};

use blockleos_kernel::mm::{align_up, BLOCK_SIZE};

use blockle_boot::measure;
use blockle_boot::x86::image;
use blockle_boot::x86::qemu::{self, Status};

extern "C" {
    /// End of all kernel `.bss` (image, page tables, boot stack). Defined by
    /// `crates/boot/link/pvh-x86_64.ld`. The frame allocator is floored above
    /// this, so it and the module's read-execute block never overlap memory the
    /// running kernel uses.
    static __bss_end: u8;
}

/// PVH Rust entry. Called by `blockle_boot::arch`'s trampoline with
/// `start_info` = the physical address of the loader's `hvm_start_info`.
///
/// `#[no_mangle]` / `extern "C"` because the entry assembly calls it by name;
/// the symbol is `blockle_boot::arch::X86_64_RUST_ENTRY_SYMBOL`.
#[no_mangle]
pub extern "C" fn blockle_boot_main(start_info: u64) -> ! {
    // SAFETY: COM1 is the conventional 16550 base in QEMU and on PC-class
    // hardware, nothing else drives it, and this is the only console
    // constructed on the normal path. Ring 0, so port I/O is permitted.
    let mut con = unsafe { console::com1() };

    // SAFETY: `start_info` is the identity-mapped handover structure the
    // trampoline passed in %ebx; `read_boot_info` treats it as untrusted.
    let mut boot_info = unsafe { blockleos_kernel::hw::pvh::read_boot_info(start_info) };

    banner(&mut con, "PVH -kernel", start_info);
    kinit(&mut con, &mut boot_info)
}

/// UEFI Rust entry. A loader jumps here after `ExitBootServices`, passing a
/// `*const KernelBootInfo` as the first SysV argument — the ABI named by
/// [`blockleos_kernel::boot_info::KERNEL_UEFI_ENTRY_SYMBOL`]. Kept in every
/// build by [`KEEP_UEFI_ENTRY`] so the loader can resolve it.
#[no_mangle]
pub extern "C" fn blockle_kernel_uefi_main(info: *const KernelBootInfo) -> ! {
    // SAFETY: on the UEFI path nothing else drives COM1 after ExitBootServices.
    let mut con = unsafe { console::com1() };

    // SAFETY: `info` is the handoff structure the verified loader built and
    // passed; `boot_info_from_uefi` validates its magic and bounds the table.
    let mut boot_info = unsafe { boot_info_from_uefi(info) };

    banner(&mut con, "UEFI+OVMF", info as u64);
    kinit(&mut con, &mut boot_info)
}

/// Keep [`blockle_kernel_uefi_main`] in the image even when the PVH build never
/// references it, so a UEFI loader can always find the symbol. `#[used]` forces
/// the static (and thus the function it points at) into the output.
#[used]
static KEEP_UEFI_ENTRY: extern "C" fn(*const KernelBootInfo) -> ! = blockle_kernel_uefi_main;

/// The shared init path, identical whichever entry ran: measure, protect, load.
fn kinit(con: &mut Uart16550, boot_info: &mut BootInfo) -> ! {
    // --- measure this image --------------------------------------------
    write_line(con, "[init] measuring this image");
    let Some(bounds) = image::bounds() else {
        write_line(con, "  [FAIL]  linker symbols out of order; wrong linker script?");
        terminal(con, false)
    };
    // SAFETY: the trampoline identity-maps the first 4 GiB before any Rust runs
    // and the linker ASSERT keeps the image inside it, so every byte of
    // [__image_start, __image_end) is mapped and readable, and nothing has
    // written to it yet (measurement is taken before `W^X` re-protection).
    let image_bytes = unsafe { image::as_slice(bounds) };
    let m = measure::digest(bounds.base, image_bytes);
    write_str(con, "  image.base   = ");
    write_hex_u64(con, m.base);
    write_str(con, "\n  image.len    = ");
    write_dec_u64(con, m.len);
    write_line(con, " bytes");
    write_str(con, "  image.sha256 = ");
    write_hex(con, &m.digest);
    write_line(con, "");
    boot_info.set_kernel_image(m.base, m.len);

    // --- install the IDT -----------------------------------------------
    write_line(con, "[init] installing a minimal IDT (a CPU fault -> printed failure)");
    // SAFETY: called once, before anything that could fault relies on a
    // handler, in ring 0.
    unsafe { idt::install() };

    // --- re-protect the image W^X --------------------------------------
    write_line(con, "[init] re-protecting the image W^X (NX on data; image stays executable)");
    // SAFETY: `bounds` is the range the running code and its stack live in, so
    // its 2 MiB page(s) stay executable+writable while every other page is
    // marked non-executable. Only this path touches the boot page tables.
    unsafe { paging::apply_wx(m.base, m.base.saturating_add(m.len)) };

    // --- kmain: the verified module loader -----------------------------
    //
    // Floor the frame allocator above the end of all kernel `.bss` (rounded up
    // to a 2 MiB page), so the allocator window and the module's read-execute
    // block can never overlap the image, its page tables, or its live stack.
    let bss_end = core::ptr::addr_of!(__bss_end) as u64;
    let alloc_floor = align_up(bss_end, BLOCK_SIZE);
    let passed = kmain::run(con, boot_info, alloc_floor);

    terminal(con, passed)
}

/// Build a [`BootInfo`] from a UEFI loader's handoff structure.
///
/// # Safety
///
/// `info` must be a `KernelBootInfo` the loader filled, with its `memmap_paddr`
/// pointing at `memmap_entries` 24-byte records in identity-mapped memory.
unsafe fn boot_info_from_uefi(info: *const KernelBootInfo) -> BootInfo {
    if info.is_null() {
        return BootInfo::fallback();
    }
    // SAFETY: the caller guarantees `info` points at a readable KernelBootInfo.
    let header = unsafe { core::ptr::read_unaligned(info) };
    if header.magic != KERNEL_BOOT_INFO_MAGIC {
        return BootInfo::fallback();
    }
    let entries = header.memmap_entries as usize;
    if header.memmap_paddr == 0 || entries == 0 {
        return BootInfo::fallback();
    }
    let n = entries.min(MAX_REGIONS);
    let bytes_len = n.saturating_mul(24);
    // SAFETY: the table is `entries` 24-byte records at `memmap_paddr`,
    // identity-mapped; `n <= entries` bounds the slice.
    let table = unsafe { core::slice::from_raw_parts(header.memmap_paddr as *const u8, bytes_len) };
    let mut boot_info = BootInfo::new(BootSource::Uefi);
    boot_info.set_kernel_image(header.kernel_base, header.kernel_len);
    decode_memmap(&mut boot_info, table, n);
    boot_info
}

/// The build banner and honesty preamble, printed before any work.
fn banner(con: &mut impl Sink, path: &str, boot_info_addr: u64) {
    write_line(con, "\n================================================");
    write_line(con, " BlockleOS kernel (Phase 4)");
    write_str(con, " crate ");
    write_str(con, env!("CARGO_PKG_NAME"));
    write_str(con, " ");
    write_line(con, env!("CARGO_PKG_VERSION"));
    write_str(con, " target x86_64-unknown-none, boot path ");
    write_line(con, path);
    write_str(con, " boot-info at ");
    write_hex_u64(con, boot_info_addr);
    write_line(con, "");
    write_line(con, "================================================");
    write_line(con, "REFERENCE / EMULATED. QEMU-TCG: functional correctness + size only.");
    write_line(con, "  No cycle / wall-clock / energy figure is produced or implied.");
    write_line(con, "  No hardware root of trust: the module signing key is a development");
    write_line(con, "  key derived in-image (in .rodata), and nothing measured this image");
    write_line(con, "  before it ran. W^X / NX are configured and exercised, not enforced.");
    write_line(con, "  ML-DSA is the normal module verifier here (pqverify --features mldsa).");
    write_line(con, "================================================\n");
}

/// Print the gate markers and stop. `pass` decides `RESULT=PASS`/`RESULT=FAIL`.
fn terminal(con: &mut impl Sink, pass: bool) -> ! {
    write_line(con, "");
    if pass {
        write_line(con, "kernel: all checks passed");
        write_line(con, "RESULT=PASS");
    } else {
        write_line(con, "kernel: one or more checks FAILED");
        write_line(con, "RESULT=FAIL");
    }
    write_line(con, "END");

    let status = if pass { Status::Success } else { Status::Failure };
    // SAFETY: the kernel-bin build runs under QEMU with
    // `-device isa-debug-exit,iobase=0xf4`; nothing else owns that port. Absent
    // the device the write is a no-op and `qemu::exit` falls through to a hlt
    // loop — the correct end for a kernel with nothing to hand over to.
    unsafe { qemu::exit(status) }
}

/// Where a panic goes. There should be none — the lints deny panicking
/// constructs — but `no_std` requires the handler, and it must never let a
/// panic read as a pass: it prints a failing verdict and exits with failure.
#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: a panic abandons the normal flow, so the console built in the
    // entry path is no longer in use; re-taking COM1 is the last useful action.
    let mut con = unsafe { console::com1() };
    write_line(&mut con, "\n!!! KERNEL PANIC. A kernel must not do this. Halting.");
    write_line(&mut con, "RESULT=FAIL");
    write_line(&mut con, "END");
    // SAFETY: as `terminal`, with the failing status so no harness reads a
    // panic as a pass.
    unsafe { qemu::exit(Status::Failure) }
}
