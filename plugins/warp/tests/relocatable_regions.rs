//! Tests that function GUIDs do not depend on the address the image is based at.
use binaryninja::headless::Session;
use std::path::Path;
use tempdir::TempDir;
use warp::signature::function::FunctionGUID;
use warp_ninja::{function_guid, relocatable_regions};

const CODE_OFFSET: u64 = 0x11000;
const CODE_SIZE: u64 = 0x12000;
const RAM_OFFSET: u64 = 0x20000000;

/// Builds an x86 ELF with a code segment at `base` and a writable segment far away from it, which is
/// the usual layout of microcontroller firmware.
///
/// The code calls a second function, reads an absolute address in the code segment and returns the
/// constant `value`.
fn firmware_elf(base: u32, value: u32) -> Vec<u8> {
    let entry = base + CODE_OFFSET as u32;
    let file_offset = 0x1000u32;

    let mut elf = b"\x7fELF\x01\x01\x01".to_vec();
    elf.resize(16, 0);
    for half in [2u16, 3] {
        elf.extend(half.to_le_bytes());
    }
    for word in [1, entry, 52, 0, 0] {
        elf.extend(word.to_le_bytes());
    }
    for half in [52u16, 32, 2, 40, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    let size = CODE_SIZE as u32;
    for word in [1, file_offset, base, base, size, size, 5, 0x1000] {
        elf.extend(word.to_le_bytes());
    }
    let ram = base + RAM_OFFSET as u32;
    for word in [1, 0, ram, ram, 0, 0x1000, 6, 0x1000] {
        elf.extend(word.to_le_bytes());
    }

    let mut code = vec![0u8; CODE_SIZE as usize];
    let mut body = vec![0xe8];
    body.extend(0xfbu32.to_le_bytes()); // call entry + 0x100
    body.extend([0x8b, 0x0d]);
    body.extend((entry + 0x200).to_le_bytes()); // mov ecx, dword [entry + 0x200]
    body.push(0xb8);
    body.extend(value.to_le_bytes()); // mov eax, value
    body.push(0xc3);
    let start = CODE_OFFSET as usize;
    code[start..start + body.len()].copy_from_slice(&body);
    code[start + 0x100..start + 0x103].copy_from_slice(&[0x31, 0xc0, 0xc3]);

    elf.resize(file_offset as usize, 0);
    elf.extend(code);
    elf
}

fn entry_guid(session: &Session, dir: &Path, base: u32, value: u32) -> FunctionGUID {
    let path = dir.join(format!("{base:x}_{value:x}"));
    std::fs::write(&path, firmware_elf(base, value)).unwrap();
    let view = session.load(&path).expect("Failed to load view");
    let entry = base as u64 + CODE_OFFSET;
    let functions = view.functions_at(entry);
    let function = functions.iter().next().expect("No function at the entry");
    // NOTE: The cached GUID may come from the WARP plugin bundled with Binary Ninja.
    function_guid(&function, &function.lifted_il().unwrap())
}

// NOTE: This is a single test because Binary Ninja cannot load a file after the first session is closed.
#[test]
fn guid_is_independent_of_zero_base() {
    let session = Session::new().expect("Failed to initialize session");
    let dir = TempDir::new("warp_zero_base").unwrap();
    let guid = |base, value| entry_guid(&session, dir.path(), base, value);

    let path = dir.path().join("firmware");
    std::fs::write(&path, firmware_elf(0, 5)).unwrap();
    let view = session.load(&path).expect("Failed to load view");
    assert!(view.segments().iter().any(|s| s.address_range().start == 0));
    let regions = relocatable_regions(&view);
    let contains = |address: u64| regions.iter().any(|r| r.contains(&address));
    assert!(contains(RAM_OFFSET), "RAM is missing: {regions:x?}");
    assert!(
        !contains(0) && !contains(5),
        "Small constants are included: {regions:x?}"
    );

    assert_eq!(guid(0x400000, 5), guid(0x800000, 5));
    assert_ne!(guid(0, 5), guid(0, 6), "The returned constant is masked");
    assert_eq!(
        guid(0, 5),
        guid(0x400000, 5),
        "The GUID depends on the zero base"
    );
    assert!(contains(CODE_OFFSET), "Code is missing: {regions:x?}");
}
