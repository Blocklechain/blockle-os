//! Drivers: loadable kernel modules, and the demonstration that loading one
//! goes through the ML-DSA verification gate.
//!
//! A driver *is* a module (`docs/phase4-kernel.md` §3-4): it ships as a signed
//! `BLKIMG1` container, it is verified through `pqverify`'s public API before
//! anything maps it executable, and only a verification that returned `Ok`
//! yields the `#[must_use]` token that [`crate::gate::map_and_run`] demands by
//! value. This module adds:
//!
//! * [`demo_console`] — a demo driver whose `init` prints to the console;
//! * [`fixtures`] — a signed demo-driver container and a trust root (data);
//! * [`sample`] — the harness that routes the signed container through
//!   [`crate::gate::authorize_module`] → [`crate::gate::map_and_run`], runs the
//!   driver on accept, and proves tampered variants are each refused and never
//!   run;
//! * [`DemoModuleMapper`] — the emulated stand-in for the arch paging layer,
//!   so the demo exercises the real [`crate::gate::map_and_run`] end to end.
//!
//! Everything here is **QEMU-emulated**. The verification is real (it is the
//! same `pqverify` the chain uses); the map-executable/run step is exercised
//! functionally under QEMU-TCG, and its real memory-protection enforcement is a
//! hardware property.
//!
//! `pqverify` and `pqverify-ffi` are **not** modified; the verifier is reached
//! only through its public ML-DSA API, by way of [`crate::gate`].

pub mod demo_console;
pub mod fixtures;
pub mod sample;

pub use sample::run_driver_load_demo;

use blockle_boot::fmt::Sink;

use crate::capabilities::Capabilities;
use crate::gate::{Error, ModuleMapper};

/// Write a string to a trait-object console, translating `\n` to `\r\n`.
///
/// `blockle_boot::fmt`'s writers are generic over `impl Sink`, which the driver
/// subsystem cannot use where it holds the console as `&mut dyn Sink` (a trait
/// object does not itself satisfy a `T: Sink` bound). These two helpers write
/// over the object-safe [`Sink::put`] directly, with the same CRLF translation
/// and the same no-panic shape.
pub fn put_str(console: &mut dyn Sink, text: &str) {
    for byte in text.as_bytes() {
        if *byte == b'\n' {
            console.put(b'\r');
        }
        console.put(*byte);
    }
}

/// Write a string followed by a newline, over a trait-object console.
pub fn put_line(console: &mut dyn Sink, text: &str) {
    put_str(console, text);
    put_str(console, "\n");
}

/// The emulated module mapper used by the driver-load demonstration.
///
/// [`crate::gate::map_and_run`] is kept portable by delegating the actual
/// page-table work to a [`ModuleMapper`]; on the device that trait is
/// implemented by `hw::mapper` against real paging. For the demonstration this
/// stand-in does **not** build a real W^X mapping — it logs the step it would
/// perform and, from [`ModuleMapper::run_init`], dispatches to the in-kernel
/// [`demo_console`] driver, which is the emulated representation of the verified
/// module's `init` entry. This is the honest boundary: the gate decision above
/// it is real; the mapping/enforcement here is emulated (needs silicon).
pub struct DemoModuleMapper<'c> {
    console: &'c mut dyn Sink,
    mapped: bool,
    ran: bool,
}

impl<'c> DemoModuleMapper<'c> {
    /// Build a mapper that reports onto `console` and dispatches the demo
    /// driver.
    pub fn new(console: &'c mut dyn Sink) -> Self {
        Self {
            console,
            mapped: false,
            ran: false,
        }
    }

    /// Whether `map_executable` was reached (a bad module must never get here).
    #[must_use]
    pub const fn mapped(&self) -> bool {
        self.mapped
    }

    /// Whether the driver's `init` was actually run.
    #[must_use]
    pub const fn ran(&self) -> bool {
        self.ran
    }
}

impl ModuleMapper for DemoModuleMapper<'_> {
    fn map_executable(&mut self, payload: &[u8], caps: Capabilities) -> Result<u64, Error> {
        self.mapped = true;
        let _ = (payload, caps);
        put_line(
            self.console,
            "demo-console: mapped code region R+X under W^X (emulated; enforcement needs silicon)",
        );
        // A cosmetic, non-null base. The emulated run_init ignores the address;
        // on the device the mapper returns the real mapped base.
        Ok(0x0010_0000)
    }

    fn run_init(&mut self, entry: u64) -> Result<(), Error> {
        let _ = entry;
        self.ran = true;
        demo_console::init(self.console);
        Ok(())
    }
}
