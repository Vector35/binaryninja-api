// Copyright 2021-2026 Vector 35 Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Adds function starts from the `.eh_frame` unwind table, which survives stripping and
//! has an entry for each function compiled with unwind tables.

use std::collections::HashMap;

use binaryninja::binary_view::{BinaryView, BinaryViewBase};
use binaryninja::settings::Settings;
use binaryninja::workflow::{activity, Activity, AnalysisContext, Workflow};
use gimli::{
    BaseAddresses, CallFrameInstruction, CommonInformationEntry, EhFrame, EhFrameHdr,
    EhFrameOffset, EndianSlice, Error, FrameDescriptionEntry, Reader, RunTimeEndian, UnwindSection,
    Vendor,
};

pub(crate) fn register_activity() -> Result<(), ()> {
    Settings::global().register_group_with_description(
        "analysis.dwarf",
        "DWARF",
        "How DWARF data in the binary is used.",
    );
    let config = activity::Config::action(
        "analysis.dwarf.ehFrameFunctionStarts",
        ".eh_frame Function Starts",
        "Add function starts from the unwind table (.eh_frame).",
    )
    .eligibility(activity::Eligibility::auto().run_once(true));
    let activity = Activity::new_with_action(config, |context: &AnalysisContext| {
        let view = context.view();
        if view.file().is_database_backed() {
            // A database saved without this activity having run has no run-once state for it.
            // Leave the analysis saved in a database as it is.
            return;
        }

        add_function_starts(&view)
    });
    Workflow::cloned("core.module.metaAnalysis")
        .ok_or(())?
        .activity_before(&activity, "core.module.update")?
        .register()?;
    Ok(())
}

/// The kind of code at the start of an FDE.
enum EntryKind {
    /// Nothing has set up the frame yet.
    FunctionEntry,
    /// The frame is already set up, so the range doesn't start a function. GCC's `foo.cold` is an
    /// example when the function splits after its prologue.
    Fragment,
    /// A signal frame. On x86 its FDE starts one byte before the trampoline's code.
    SignalTrampoline,
}

/// Returns whether the initial instructions of `cie` set up a frame. An assembler can move the
/// leading instructions of an FDE into a CIE of its own, which leaves the FDE with none.
///
/// The CIE of a function entry defines the CFA once. It can also place the return address at the
/// top of the stack, where a call leaves it on x86.
fn cie_sets_up_frame<R: Reader<Offset = usize>>(
    eh_frame: &EhFrame<R>,
    bases: &BaseAddresses,
    cie: &CommonInformationEntry<R>,
) -> gimli::Result<bool> {
    let return_address = cie.return_address_register();
    let data_alignment = cie.data_alignment_factor();
    let mut cfa_offset = None;
    let mut instructions = cie.instructions(eh_frame, bases);
    while let Some(instruction) = instructions.next()? {
        let return_address_offset = match instruction {
            CallFrameInstruction::Nop
            | CallFrameInstruction::ArgsSize { .. }
            | CallFrameInstruction::Undefined { .. }
            | CallFrameInstruction::SameValue { .. }
            | CallFrameInstruction::Restore { .. } => continue,
            CallFrameInstruction::DefCfa { offset, .. } if cfa_offset.is_none() => {
                cfa_offset = Some(offset as i64);
                continue;
            }
            CallFrameInstruction::DefCfaSf {
                factored_offset, ..
            } if cfa_offset.is_none() => {
                cfa_offset = Some(factored_offset.wrapping_mul(data_alignment));
                continue;
            }
            CallFrameInstruction::DefCfaRegister { .. } if cfa_offset.is_none() => {
                cfa_offset = Some(0);
                continue;
            }
            CallFrameInstruction::Offset {
                register,
                factored_offset,
            } if register == return_address => {
                (factored_offset as i64).wrapping_mul(data_alignment)
            }
            CallFrameInstruction::OffsetExtendedSf {
                register,
                factored_offset,
            } if register == return_address => factored_offset.wrapping_mul(data_alignment),
            _ => return Ok(true),
        };
        if cfa_offset != Some(return_address_offset.wrapping_neg()) {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Classifies the code at the start of `fde`. An FDE starts at a function entry if nothing in its
/// CIE sets up a frame and no call frame instruction before its first location advance saves a
/// register or moves the CFA.
///
/// An FDE instruction that restates a CIE rule also makes the FDE a `Fragment`. LLVM marks the
/// parts it splits from a function that way on x86.
///
/// A part split from a function before the function sets up its frame has the unwind rules of a
/// function entry, so it is classified as one.
fn classify<R: Reader<Offset = usize>>(
    eh_frame: &EhFrame<R>,
    bases: &BaseAddresses,
    fde: &FrameDescriptionEntry<R>,
) -> gimli::Result<EntryKind> {
    if fde.is_signal_trampoline() {
        return Ok(EntryKind::SignalTrampoline);
    }

    if cie_sets_up_frame(eh_frame, bases, fde.cie())? {
        return Ok(EntryKind::Fragment);
    }

    let mut instructions = fde.instructions(eh_frame, bases);
    while let Some(instruction) = instructions.next()? {
        match instruction {
            CallFrameInstruction::SetLoc { .. } | CallFrameInstruction::AdvanceLoc { .. } => break,
            // None of these saves a register or moves the CFA, so the frame is unchanged from
            // function entry.
            CallFrameInstruction::Nop
            | CallFrameInstruction::ArgsSize { .. }
            | CallFrameInstruction::Undefined { .. }
            | CallFrameInstruction::SameValue { .. }
            | CallFrameInstruction::Restore { .. } => {}
            _ => return Ok(EntryKind::Fragment),
        }
    }

    Ok(EntryKind::FunctionEntry)
}

/// Returns the offsets of the FDEs in `eh_frame`, up to its zero terminator or the first record
/// that doesn't fit. gimli's `entries` stops at the first CIE it can't parse, and this doesn't.
fn fde_offsets(eh_frame: &[u8], endian: RunTimeEndian) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut input = EndianSlice::new(eh_frame, endian);
    while !input.is_empty() {
        let offset = eh_frame.len() - input.len();
        let Ok((length, _)) = input.read_initial_length() else {
            break;
        };
        if length == 0 {
            break;
        }

        let mut content = input;
        if input.skip(length).is_err() {
            break;
        }

        // The ID field is zero in a CIE. In an FDE it holds the distance back to its CIE.
        if content.read_u32().is_ok_and(|id| id != 0) {
            offsets.push(offset);
        }
    }

    offsets
}

/// The `.eh_frame` data of a view and the FDEs to read from it.
struct EhFrameData {
    address: u64,
    bytes: Vec<u8>,
    fde_offsets: Vec<usize>,
}

impl EhFrameData {
    fn from_section(view: &BinaryView, endian: RunTimeEndian) -> Option<Self> {
        let section = view
            .section_by_name(".eh_frame")
            .filter(|section| !section.is_empty())?;
        let bytes = read_file_backed(view, section.start(), section.len())?;
        let fde_offsets = fde_offsets(&bytes, endian);
        Some(Self {
            address: section.start(),
            bytes,
            fde_offsets,
        })
    }

    /// Finds `.eh_frame` through `.eh_frame_hdr` for files without section headers. The search
    /// table in `.eh_frame_hdr` lists the FDEs. Nothing records where `.eh_frame` ends, so this
    /// reads to the end of the file-backed part of its segment.
    fn from_header(
        view: &BinaryView,
        endian: RunTimeEndian,
        address_size: u8,
        rebase: u64,
    ) -> Option<Self> {
        let section = view.section_by_name(".eh_frame_hdr")?;
        let bytes = read_file_backed(view, section.start(), section.len())?;
        let bases = BaseAddresses::default().set_eh_frame_hdr(section.start().wrapping_sub(rebase));
        let header = EhFrameHdr::new(&bytes, endian)
            .parse(&bases, address_size)
            .ok()?;
        let eh_frame_ptr = header.eh_frame_ptr().direct().ok()?;
        let table = header.table()?;
        let mut fde_offsets = Vec::new();
        let mut entries = table.iter(&bases);
        loop {
            let fde = match entries.next() {
                Ok(Some((_, fde))) => fde,
                Ok(None) => break,
                Err(error) => {
                    // Keep the entries read before the error.
                    tracing::warn!(
                        "Stopped reading the .eh_frame_hdr search table after {} entries: {error}",
                        fde_offsets.len()
                    );
                    break;
                }
            };

            // Give up if an entry is an indirect pointer. Skip an entry that points before
            // `.eh_frame`.
            let offset = fde.direct().ok()?.checked_sub(eh_frame_ptr);
            if let Some(offset) = offset.and_then(|offset| usize::try_from(offset).ok()) {
                fde_offsets.push(offset);
            }
        }

        // A table can repeat an entry. Parse each FDE once.
        fde_offsets.sort_unstable();
        fde_offsets.dedup();

        let address = eh_frame_ptr.wrapping_add(rebase);
        Some(Self {
            address,
            bytes: read_file_backed(view, address, usize::MAX)?,
            fde_offsets,
        })
    }
}

/// Reads up to `length` bytes at `address`, stopping at the end of the file-backed part of the
/// segment. The file's headers can claim any size, so `length` is only an upper bound.
fn read_file_backed(view: &BinaryView, address: u64, length: usize) -> Option<Vec<u8>> {
    let segment = view.segment_at(address)?;
    let backing = segment.parent_backing()?;
    let backed_end = segment
        .address_range()
        .start
        .checked_add(backing.end - backing.start)?;
    let backed_length = usize::try_from(backed_end.checked_sub(address)?).ok()?;
    Some(view.read_vec(address, length.min(backed_length)))
}

fn add_function_starts(view: &BinaryView) {
    let Some(platform) = view.default_platform() else {
        return;
    };
    let arch_name = platform.arch().name();
    if matches!(arch_name.as_str(), "armv7" | "armv7eb" | "thumb2" | "thumb2eb") {
        // An FDE start has no Thumb bit, so it doesn't say whether its code is ARM or Thumb.
        return;
    }

    let endian = dwarfreader::get_endian(view);
    let address_size = view.address_size() as u8;
    // The `.eh_frame` pointers in a relocatable view already resolve to view addresses. They are
    // either relative to the section or relocated by the view. Any other view holds link-time
    // addresses, which need the distance the view moved the image.
    let rebase = if view.relocatable() {
        0
    } else {
        view.image_base().wrapping_sub(view.original_image_base())
    };
    let Some(data) = EhFrameData::from_section(view, endian)
        .or_else(|| EhFrameData::from_header(view, endian, address_size, rebase))
    else {
        return;
    };

    let mut eh_frame = EhFrame::new(&data.bytes, endian);
    eh_frame.set_address_size(address_size);
    if arch_name == "aarch64" {
        eh_frame.set_vendor(Vendor::AArch64);
    }
    let bases = BaseAddresses::default().set_eh_frame(data.address.wrapping_sub(rebase));
    let address_mask = match address_size {
        8.. => u64::MAX,
        size => (1 << (8 * size as u32)) - 1,
    };

    let mut cies = HashMap::new();
    let mut found = 0;
    let mut fragments = 0;
    let mut trampolines = 0;
    let mut outside_code = 0;
    let mut unsupported = 0;
    let mut malformed = 0;
    for offset in data.fde_offsets {
        let fde = eh_frame.fde_from_offset(&bases, EhFrameOffset(offset), |section, bases, cie| {
            cies.entry(cie)
                .or_insert_with(|| section.cie_from_offset(bases, cie))
                .clone()
        });
        let fde = match fde {
            Ok(fde) => fde,
            Err(Error::UnknownVersion(_) | Error::UnknownAugmentation) => {
                unsupported += 1;
                continue;
            }
            Err(_) => {
                malformed += 1;
                continue;
            }
        };
        if fde.len() == 0 {
            continue;
        }

        match classify(&eh_frame, &bases, &fde) {
            Ok(EntryKind::FunctionEntry) => {}
            Ok(EntryKind::Fragment) => {
                fragments += 1;
                continue;
            }
            Ok(EntryKind::SignalTrampoline) => {
                trampolines += 1;
                continue;
            }
            Err(_) => {
                malformed += 1;
                continue;
            }
        }

        let address = fde.initial_address().wrapping_add(rebase) & address_mask;
        if !view.offset_executable(address) {
            outside_code += 1;
            continue;
        }

        found += 1;
        if view.functions_at(address).is_empty() {
            view.add_auto_function_with_platform(address, &platform);
        }
    }

    tracing::info!(
        "Found {found} function starts in .eh_frame (skipped {fragments} fragments, \
        {trampolines} signal trampolines, {outside_code} outside code)"
    );
    if unsupported > 0 {
        tracing::info!(
            "Skipped {unsupported} FDEs in .eh_frame whose CIE has an unsupported version or augmentation"
        );
    }
    if malformed > 0 {
        tracing::warn!("Skipped {malformed} malformed FDEs in .eh_frame");
    }
}
