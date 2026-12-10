//! A minimal ELF reader: section sizes, section addresses, and symbol values.
//!
//! Adapted from `bench/src/elf.rs`. The flash figures in the per-board report
//! are section sizes from the linked image, and the budget check needs the
//! load addresses of those sections to confirm the image was linked against the
//! STM32F405 map (vector table at `0x0800_0000`) and not the generic
//! `0x0000_0000`-based bench map.
//!
//! It is hand-written for the same reasons the bench reader is: no cross
//! binutils is assumed to be installed, and no heavyweight ELF dependency is
//! pulled in for a hundred lines of section-header and symbol-table parsing.
//! It parses exactly what it needs and errors on everything else — including
//! big-endian files — rather than guessing, because reading the wrong offsets
//! would produce plausible-looking numbers, the worst possible failure here.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Section header type: `SHT_SYMTAB`.
const SHT_SYMTAB: u32 = 2;

/// One section's size and load address.
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// Size in bytes.
    pub size: u64,
    /// `sh_addr`: the virtual (load) address, 0 for a non-allocated section.
    pub addr: u64,
}

/// What the harness needs out of a linked firmware image.
#[derive(Debug, Clone)]
pub struct Image {
    /// Section name to (size, address), for every section in the file.
    pub sections: BTreeMap<String, Section>,
    /// Symbol name to value, for every named symbol in `.symtab`.
    pub symbols: BTreeMap<String, u64>,
    /// 32 or 64.
    pub class_bits: u8,
}

impl Image {
    /// Size of a section, or zero if the linker emitted none.
    ///
    /// Zero rather than `None`: an absent `.data` section and a `.data` section
    /// of length zero mean the same thing for a flash figure, and treating the
    /// first as unknown would turn a known total into "not measured".
    #[must_use]
    pub fn section_size(&self, name: &str) -> u64 {
        self.sections.get(name).map_or(0, |s| s.size)
    }

    /// Load address of a section, if it has one.
    #[must_use]
    pub fn section_addr(&self, name: &str) -> Option<u64> {
        self.sections
            .get(name)
            .filter(|s| s.addr != 0)
            .map(|s| s.addr)
    }

    /// Everything that occupies flash: the vector table, code, read-only data,
    /// and the load image of `.data`.
    ///
    /// `.bss` is excluded because it is RAM; the Cortex-M linker script marks it
    /// `NOLOAD` precisely so it does not consume flash. Identical definition to
    /// `bench`'s, so a figure here is comparable to a figure there.
    #[must_use]
    pub fn flash_bytes(&self) -> u64 {
        self.section_size(".vector_table")
            + self.section_size(".text")
            + self.section_size(".rodata")
            + self.section_size(".data")
    }

    /// Statically-allocated RAM: `.data` (initialised) plus `.bss` (zeroed).
    /// This is what sits in SRAM before a single byte of stack is used, and the
    /// budget check adds the stack high-water on top of it.
    #[must_use]
    pub fn static_ram_bytes(&self) -> u64 {
        self.section_size(".data") + self.section_size(".bss")
    }

    /// A function symbol's entry address, with the Thumb bit cleared.
    ///
    /// On ARM the symbol-table value of a Thumb function has bit 0 set — that is
    /// how `bx` knows to stay in Thumb state. It is not part of the address.
    pub fn function_address(&self, name: &str) -> Result<u64> {
        let raw = self
            .symbols
            .get(name)
            .copied()
            .with_context(|| format!("symbol `{name}` not found in the image"))?;
        Ok(raw & !1)
    }
}

/// Read section sizes/addresses and symbols out of a little-endian ELF file.
pub fn read(path: &Path) -> Result<Image> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse(&bytes).with_context(|| format!("parsing {}", path.display()))
}

fn parse(bytes: &[u8]) -> Result<Image> {
    if bytes.get(..4) != Some(b"\x7fELF") {
        bail!("not an ELF file");
    }
    let class_bits = match bytes.get(4) {
        Some(1) => 32u8,
        Some(2) => 64u8,
        other => bail!("unknown ELF class {other:?}"),
    };
    if bytes.get(5) != Some(&1) {
        bail!(
            "big-endian ELF: this reader only handles little-endian, and guessing would \
             produce plausible wrong numbers"
        );
    }

    let (sh_offset, sh_entsize, sh_count, sh_strndx) = if class_bits == 32 {
        (
            u64::from(u32_at(bytes, 0x20)?),
            usize::from(u16_at(bytes, 0x2E)?),
            usize::from(u16_at(bytes, 0x30)?),
            usize::from(u16_at(bytes, 0x32)?),
        )
    } else {
        (
            u64_at(bytes, 0x28)?,
            usize::from(u16_at(bytes, 0x3A)?),
            usize::from(u16_at(bytes, 0x3C)?),
            usize::from(u16_at(bytes, 0x3E)?),
        )
    };

    let mut headers = Vec::with_capacity(sh_count);
    for index in 0..sh_count {
        let base = usize::try_from(sh_offset)? + index * sh_entsize;
        headers.push(SectionHeader::read(bytes, base, class_bits)?);
    }

    let shstr = headers
        .get(sh_strndx)
        .context("section-name string table index out of range")?
        .offset;

    let mut sections = BTreeMap::new();
    for header in &headers {
        let name = cstr(bytes, usize::try_from(shstr)? + header.name_offset as usize)?;
        sections.insert(
            name,
            Section {
                size: header.size,
                addr: header.addr,
            },
        );
    }

    let mut symbols = BTreeMap::new();
    for header in &headers {
        if header.kind != SHT_SYMTAB || header.entsize == 0 {
            continue;
        }
        let strtab = headers
            .get(header.link as usize)
            .context("symtab points at a missing string table")?
            .offset;
        let count = header.size / header.entsize;
        for index in 0..count {
            let base = usize::try_from(header.offset)? + usize::try_from(index * header.entsize)?;
            let (name_offset, value) = if class_bits == 32 {
                (u32_at(bytes, base)?, u64::from(u32_at(bytes, base + 4)?))
            } else {
                (u32_at(bytes, base)?, u64_at(bytes, base + 8)?)
            };
            if name_offset == 0 {
                continue;
            }
            let name = cstr(bytes, usize::try_from(strtab)? + name_offset as usize)?;
            symbols.insert(name, value);
        }
    }

    Ok(Image {
        sections,
        symbols,
        class_bits,
    })
}

struct SectionHeader {
    name_offset: u32,
    kind: u32,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

impl SectionHeader {
    fn read(bytes: &[u8], base: usize, class_bits: u8) -> Result<Self> {
        if class_bits == 32 {
            Ok(Self {
                name_offset: u32_at(bytes, base)?,
                kind: u32_at(bytes, base + 4)?,
                addr: u64::from(u32_at(bytes, base + 0x0C)?),
                offset: u64::from(u32_at(bytes, base + 0x10)?),
                size: u64::from(u32_at(bytes, base + 0x14)?),
                link: u32_at(bytes, base + 0x18)?,
                entsize: u64::from(u32_at(bytes, base + 0x24)?),
            })
        } else {
            Ok(Self {
                name_offset: u32_at(bytes, base)?,
                kind: u32_at(bytes, base + 4)?,
                addr: u64_at(bytes, base + 0x10)?,
                offset: u64_at(bytes, base + 0x18)?,
                size: u64_at(bytes, base + 0x20)?,
                link: u32_at(bytes, base + 0x28)?,
                entsize: u64_at(bytes, base + 0x38)?,
            })
        }
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    let slice: [u8; 2] = bytes
        .get(at..at + 2)
        .context("truncated ELF")?
        .try_into()
        .context("truncated ELF")?;
    Ok(u16::from_le_bytes(slice))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    let slice: [u8; 4] = bytes
        .get(at..at + 4)
        .context("truncated ELF")?
        .try_into()
        .context("truncated ELF")?;
    Ok(u32::from_le_bytes(slice))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
    let slice: [u8; 8] = bytes
        .get(at..at + 8)
        .context("truncated ELF")?
        .try_into()
        .context("truncated ELF")?;
    Ok(u64::from_le_bytes(slice))
}

fn cstr(bytes: &[u8], at: usize) -> Result<String> {
    let tail = bytes.get(at..).context("string offset past end of file")?;
    let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}
