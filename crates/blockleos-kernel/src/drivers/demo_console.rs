//! The demo driver: the code that runs *after* the gate authorizes a load.
//!
//! A driver is a module. In the product, a verified module's relocated code is
//! mapped executable by [`crate::gate::map_and_run`] and its `init` entry is
//! called through the platform's [`crate::gate::ModuleMapper`]. On this
//! **QEMU-emulated** bring-up there is no relocatable object to jump into, so
//! the demo driver's body is this in-kernel Rust: the demonstration's
//! [`super::DemoModuleMapper`] stands in for the arch paging layer and, from its
//! `run_init`, calls [`init`] here. The thing being demonstrated is the *gate* —
//! that this code runs only on the far side of a passing ML-DSA verification —
//! not the driver's behaviour, which is one line of console output.
//!
//! Honesty: the console line proves `init` was reached. It does not prove
//! W^X/NX enforcement, relocation, or isolation; those are configured and
//! functionally exercised under QEMU but their real enforcement is a hardware
//! property (see `docs/phase4-kernel.md` §needs_silicon).

use blockle_boot::fmt::Sink;

use crate::capabilities;

use super::put_line;

/// The driver's name, matching the `name` field of its signed module manifest.
pub const NAME: &str = "demo-console";

/// The capabilities the demo driver declares in its manifest: the serial
/// console, and nothing else. The gate refuses to load it unless the kernel's
/// policy grants at least this set.
pub const CAPABILITIES: u64 = capabilities::CONSOLE;

/// The driver's `init`, run by the mapper once the gate has authorized the load.
///
/// In a real module this is machine code at the manifest's `init_offset`; here
/// it is the in-kernel stand-in the emulated mapper dispatches to. It only
/// writes to the console — the one capability the driver declared.
pub fn init(console: &mut dyn Sink) {
    put_line(console, "demo-console: init() running (verified driver)");
}
