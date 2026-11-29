use binaryninja::binary_view::search::SearchQuery;
use binaryninja::binary_view::{
    register_binary_view_type, AnalysisProgress, BinaryView, BinaryViewBase, CustomBinaryView,
    CustomBinaryViewType, StringType,
};
use binaryninja::data_buffer::DataBuffer;
use binaryninja::file_accessor::FileAccessor;
use binaryninja::file_metadata::{FileMetadata, SaveSettings};
use binaryninja::function::{Function, FunctionViewType};
use binaryninja::headless::Session;
use binaryninja::main_thread::execute_on_main_thread_and_wait;
use binaryninja::platform::Platform;
use binaryninja::rc::Ref;
use binaryninja::references::CodeReference;
use binaryninja::segment::SegmentBuilder;
use binaryninja::symbol::{Symbol, SymbolBuilder, SymbolType};
use binaryninja::Endianness;
use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;
use std::path::PathBuf;

#[test]
fn test_binary_loading() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    assert!(view.has_initial_analysis(), "No initial analysis");
    assert_eq!(view.analysis_progress(), AnalysisProgress::Idle);
    assert_eq!(view.file().is_analysis_changed(), false);
    assert_eq!(view.file().is_database_backed(), false);
}

#[test]
fn test_binary_saving() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    // Verify the contents before we modify.
    let contents_addr = view.original_image_base() + 0x1560;
    let original_contents = view.read_vec(contents_addr, 4);
    assert_eq!(original_contents, [0x00, 0xf1, 0x00, 0x00]);
    assert_eq!(view.write(contents_addr, &[0xff, 0xff, 0xff, 0xff]), 4);
    // Verify that we modified the binary
    let modified_contents = view.read_vec(contents_addr, 4);
    assert_eq!(modified_contents, [0xff, 0xff, 0xff, 0xff]);

    let temp_dir = tempfile::tempdir().expect("Failed to create temporary directory");
    let temp_path = temp_dir.path().join("atox.obj.new");
    // Save the modified file
    let save_view = view.clone();
    let save_path = temp_path.clone();
    execute_on_main_thread_and_wait(move || {
        // SAFETY: Running the save on the main thread ensures any previously queued main thread actions have
        // completed and no main thread action can run concurrently with the save.
        assert!(unsafe { save_view.save_to_path(&save_path) });
    });
    // Verify that the file exists and is modified.
    let new_view = binaryninja::load(temp_path).expect("Failed to load new view");
    assert_eq!(
        new_view.read_vec(contents_addr, 4),
        [0xff, 0xff, 0xff, 0xff]
    );
}

#[test]
fn test_binary_saving_database() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    // Update a symbol to verify modification
    let entry_function = view
        .entry_point_function()
        .expect("Failed to get entry point function");
    let new_entry_func_symbol =
        SymbolBuilder::new(SymbolType::Function, "test", entry_function.start()).create();
    view.define_user_symbol(&new_entry_func_symbol);
    // Verify that we modified the binary
    assert_eq!(entry_function.symbol().raw_name().to_string_lossy(), "test");
    // Save the modified database.
    let temp_dir = tempfile::tempdir().expect("Failed to create temporary directory");
    let temp_path = temp_dir.path().join("atox.obj.bndb");
    assert!(view
        .file()
        .create_database(&temp_path, &SaveSettings::new()));
    // Verify that the file exists and is modified.
    let new_view = binaryninja::load(temp_path).expect("Failed to load new view");
    let new_entry_function = new_view
        .entry_point_function()
        .expect("Failed to get entry point function");
    assert_eq!(
        new_entry_function.symbol().raw_name().to_string_lossy(),
        "test"
    );
}

#[test]
fn test_binary_view_strings() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    let image_base = view.original_image_base();
    assert!(view.strings().len() > 0);
    let str_15dc = view
        .strings()
        .iter()
        .find(|s| {
            let buffer = view
                .read_buffer(s.start, s.length)
                .expect("Failed to read string reference");
            let str = buffer.to_escaped_string(false, false);
            str.contains("Microsoft")
        })
        .expect("Failed to find string 'Microsoft (R) Optimizing Compiler'");
    assert_eq!(str_15dc.start, image_base + 0x15dc);
    assert_eq!(str_15dc.length, 33);
    assert_eq!(str_15dc.ty, StringType::AsciiString);

    let string = view
        .read_c_string_at(str_15dc.start, str_15dc.length)
        .expect("Failed to read string");
    assert_eq!(string, c"Microsoft (R) Optimizing Compiler");
}

#[test]
fn test_binary_view_search() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    let image_base = view.original_image_base();

    // Test text search.
    let txt_1580 = view
        .find_next_text(0, view.end(), "minkernel", FunctionViewType::MediumLevelIL)
        .expect("Failed to find text 'minkernel'");
    assert_eq!(txt_1580, image_base + 0x1580);

    // Test data search.
    // 65 5c 6d 69 6e 6b 65 72 6e 65 6c (prepend bytes + minkernel)
    let data = DataBuffer::new(&[
        0x65, 0x5c, 0x6d, 0x69, 0x6e, 0x6b, 0x65, 0x72, 0x6e, 0x65, 0x6c,
    ]);
    let data_1580 = view
        .find_next_data(0, view.end(), &data)
        .expect("Failed to find data");
    assert_eq!(data_1580, image_base + 0x1580);

    // Test constant search.
    let constant = 0x80000000;
    let const_26080 = view
        .find_next_constant(0, view.end(), constant, FunctionViewType::MediumLevelIL)
        .expect("Failed to find constant");
    assert_eq!(const_26080, image_base + 0x26080);

    // Test binary search.
    let query = SearchQuery::new("42 2e 64 65 ?? 75 67 24");
    let mut found: HashSet<u64> = HashSet::new();
    let found_any = view.search(&query, |offset, _data| {
        found.insert(offset);
        true
    });
    assert!(found_any);
    assert_eq!(found.len(), 1);
    assert_eq!(found.contains(&(&image_base + 0x63)), true);
}

#[test]
fn test_binary_view_find_all() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    let image_base = view.original_image_base();

    // Test text search, keeping the matched lines past the callback.
    let mut text_matches = Vec::new();
    view.find_all_text(
        0,
        view.end(),
        "minkernel",
        FunctionViewType::MediumLevelIL,
        |addr, text, line| {
            text_matches.push((addr, text.to_string(), line.clone()));
            true
        },
    );
    assert!(text_matches
        .iter()
        .any(|(addr, _, _)| *addr == image_base + 0x1580));
    assert!(text_matches
        .iter()
        .all(|(_, text, line)| !text.is_empty() && !line.to_string().is_empty()));

    // Test data search.
    let data = DataBuffer::new(b"minkernel");
    let mut data_matches = Vec::new();
    view.find_all_data(0, view.end(), &data, |addr, buffer| {
        assert_eq!(buffer.get_data(), b"minkernel");
        data_matches.push(addr);
        true
    });
    assert!(data_matches.contains(&(image_base + 0x1582)));

    // Test constant search, and that returning false stops the search.
    let constant = 0x80000000;
    let mut constant_matches = Vec::new();
    view.find_all_constant(
        0,
        view.end(),
        constant,
        FunctionViewType::MediumLevelIL,
        |addr, line| {
            constant_matches.push((addr, line.clone()));
            false
        },
    );
    assert_eq!(constant_matches.len(), 1);
    assert_eq!(constant_matches[0].0, image_base + 0x26080);
}

#[test]
fn test_binary_tags() {
    let _session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    let view = binaryninja::load(out_dir.join("atox.obj")).expect("Failed to create view");
    let tag_ty = view.create_tag_type("Test", "");
    view.add_tag(0x0, &tag_ty, "t", false);
    view.tag_type_by_name("Test")
        .expect("Failed to get tag type");
}

#[test]
fn test_code_refs_from_mixed_arch() {
    let _session = Session::new().expect("Failed to initialize session");
    // An armv7 function that switches to Thumb with `bx` and calls 0x100 from Thumb code:
    //   0x0:   add r0, pc, #1   (arm)
    //   0x4:   bx r0            (arm)
    //   0x8:   bl 0x100         (thumb)
    //   0xc:   bx lr            (thumb)
    //   0x100: bx lr            (thumb)
    let mut data = vec![0u8; 0x104];
    data[..0xe].copy_from_slice(&[
        0x01, 0x00, 0x8f, 0xe2, 0x10, 0xff, 0x2f, 0xe1, 0x00, 0xf0, 0x7a, 0xf8, 0x70, 0x47,
    ]);
    data[0x100..].copy_from_slice(&[0x70, 0x47, 0xc0, 0x46]);
    let view = BinaryView::from_data(&FileMetadata::new(), &data);
    let armv7 = Platform::by_name("linux-armv7").expect("Failed to get platform");
    let func = view
        .add_user_function_with_platform(0x0, &armv7)
        .expect("Failed to add function");
    view.update_analysis_and_wait();

    let thumb_arch = func
        .basic_blocks()
        .iter()
        .find(|block| block.start() == 0x8)
        .expect("No block at the Thumb address")
        .arch();
    assert_eq!(func.arch().name(), "armv7");
    assert_eq!(thumb_arch.name(), "thumb2");

    // The function's architecture can't decode the Thumb call.
    assert_eq!(
        view.code_refs_from_addr(0x8, Some(&func)),
        Vec::<u64>::new()
    );

    // The call site records the architecture of the calling instruction.
    let call_site = func
        .call_sites()
        .iter()
        .find(|call_site| call_site.address == 0x8)
        .expect("No call site at the Thumb address");
    assert_eq!(
        call_site.arch.map(|arch| arch.name()).as_deref(),
        Some("thumb2")
    );
    assert_eq!(view.code_refs_from(&call_site), vec![0x100]);

    // A reference built from the block's architecture works the same way.
    let source = CodeReference::new(0x8, Some(func.clone()), Some(thumb_arch));
    assert_eq!(view.code_refs_from(&source), vec![0x100]);
}

// These are the target files present in OUT_DIR
// Add the files to fixtures/bin
static TARGET_FILES: [&str; 2] = ["atox.obj", "atof.obj"];

// This is what we store to check if a function matches the expected function.
// See `test_deterministic_functions` for details.
#[derive(Debug, PartialEq)]
pub struct FunctionSnapshot {
    platform: Ref<Platform>,
    symbol: Ref<Symbol>,
}

impl From<&Function> for FunctionSnapshot {
    fn from(func: &Function) -> Self {
        Self {
            platform: func.platform().to_owned(),
            symbol: func.symbol().to_owned(),
        }
    }
}

#[test]
fn test_deterministic_functions() {
    let session = Session::new().expect("Failed to initialize session");
    let out_dir = env!("OUT_DIR").parse::<PathBuf>().unwrap();
    for file_name in TARGET_FILES {
        let path = out_dir.join(file_name);
        let view = session.load(&path).expect("Failed to load view");
        assert_eq!(view.analysis_progress(), AnalysisProgress::Idle);
        let functions: BTreeMap<u64, FunctionSnapshot> = view
            .functions()
            .iter()
            .map(|f| (f.start(), FunctionSnapshot::from(f.as_ref())))
            .collect();
        let snapshot_name = path.file_stem().unwrap().to_str().unwrap();
        insta::assert_debug_snapshot!(snapshot_name, functions);
    }
}

struct MyBinaryViewType;

impl CustomBinaryViewType for MyBinaryViewType {
    type CustomBinaryView = MyBinaryView;
    const NAME: &'static str = "MyBinaryView";

    fn create_binary_view(&self, _data: &BinaryView) -> Result<Self::CustomBinaryView, ()> {
        Ok(MyBinaryView)
    }

    fn is_valid_for(&self, data: &BinaryView) -> bool {
        let mut buffer = [0u8; 4];
        data.read(&mut buffer, 0);
        buffer == [0x42, 0x42, 0x42, 0x42]
    }
}

struct MyBinaryView;

impl BinaryViewBase for MyBinaryView {
    fn default_endianness(&self) -> Endianness {
        Endianness::LittleEndian
    }

    fn address_size(&self) -> usize {
        4
    }
}

impl CustomBinaryView for MyBinaryView {
    fn initialize(&mut self, view: &BinaryView) -> bool {
        let test_sym = SymbolBuilder::new(SymbolType::Symbolic, "hello", 0).create();
        view.define_auto_symbol(&test_sym);
        view.add_segment(SegmentBuilder::new(0..4).parent_backing(0..4).is_auto(true));
        true
    }
}

#[test]
fn test_custom_view() {
    let _session = Session::new().expect("Failed to initialize session");
    let invalid_view = BinaryView::from_data(&FileMetadata::new(), &[0x0, 0x0, 0x0, 0x0]);
    let valid_view = BinaryView::from_data(&FileMetadata::new(), &[0x42, 0x42, 0x42, 0x42]);
    assert_eq!(MyBinaryViewType.is_valid_for(&invalid_view), false);
    assert_eq!(MyBinaryViewType.is_valid_for(&valid_view), true);

    let (_, core_type) = register_binary_view_type(MyBinaryViewType);
    assert_eq!(core_type.is_valid_for(&invalid_view), false);
    assert_eq!(core_type.is_valid_for(&valid_view), true);
    assert_eq!(core_type.name(), "MyBinaryView");
    assert_eq!(core_type.is_deprecated(), false);
    assert_eq!(core_type.is_force_loadable(), false);

    let load_settings = core_type
        .load_settings_for_data(&valid_view)
        .expect("Failed to retrieve load settings");
    // We expect this setting to be seeded in by the core.
    assert!(
        load_settings.contains("loader.platform"),
        "Core returned without seeding in default loader settings"
    );

    let created_view = core_type
        .create(&valid_view)
        .expect("Failed to create view");
    assert_eq!(created_view.analysis_progress(), AnalysisProgress::Initial);

    let hello_symbol = created_view
        .symbol_by_address(0)
        .expect("Failed to get symbol");
    assert_eq!(hello_symbol.to_string(), "hello");

    assert_eq!(
        created_view.read_vec(0, 4),
        vec![0x42, 0x42, 0x42, 0x42],
        "View not backed by the parent data"
    );

    let temp_dir = tempfile::tempdir().expect("Failed to create temporary directory");
    let temp_path = temp_dir.path().join("custom_view.bin");
    let save_view = created_view.clone();
    let save_path = temp_path.clone();
    execute_on_main_thread_and_wait(move || {
        // SAFETY: Running the save on the main thread ensures any previously queued main thread actions have
        // completed and no main thread action can run concurrently with the save.
        assert!(
            unsafe { save_view.save_to_path(&save_path) },
            "Custom view did not save to path"
        );
    });
    assert_eq!(
        std::fs::read(temp_path).expect("Failed to read saved custom view"),
        [0x42, 0x42, 0x42, 0x42]
    );

    // Verify that the custom view can be written to and the default save impl has handled it
    assert_eq!(created_view.write(1, &[0x10, 0x20]), 2);
    let save_view = created_view.clone();
    execute_on_main_thread_and_wait(move || {
        let mut saved_data = Cursor::new(Vec::new());
        let mut accessor = FileAccessor::new(&mut saved_data);
        // SAFETY: Running the save on the main thread ensures any previously queued main thread actions have
        // completed and no main thread action can run concurrently with the save.
        assert!(
            unsafe { save_view.save_to_accessor(&mut accessor) },
            "Custom view did not save to accessor"
        );
        drop(accessor);
        assert_eq!(saved_data.into_inner(), vec![0x42, 0x10, 0x20, 0x42]);
    });
}
