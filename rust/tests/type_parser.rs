use binaryninja::headless::Session;
use binaryninja::platform::Platform;
use binaryninja::types::parser::{register_type_parser, ParsedType, TypeParserOption};
use binaryninja::types::{
    CoreTypeParser, QualifiedNameAndType, Type, TypeContainer, TypeParser, TypeParserError,
    TypeParserResult, TypeParserSettings,
};
use binaryninjacore_sys::BNTypeParserErrorSeverity::ErrorSeverity;
use std::path::PathBuf;

const TEST_TYPES: &str = r#"
typedef int int32_t;
typedef unsigned int uint32_t;
typedef float float_t;
typedef double double_t;
typedef char char_t;
typedef unsigned char uchar_t;
typedef short short_t;
typedef unsigned short ushort_t;
typedef long long_t;
typedef unsigned long ulong_t;
typedef long long longlong_t;
typedef unsigned long long ulonglong_t;
typedef void* void_ptr_t;
typedef int (*function_type)(int arg1, float arg2);
// This should be 2 types
typedef struct {
    int a;
    float b;
} struct_type;
"#;

#[test]
fn test_string_to_type() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").expect("windows-x86_64 exists");
    let plat_type_container = platform.type_container();
    let parser = CoreTypeParser::default();
    let parsed_type = parser
        .parse_type_string("int32_t", &platform, Some(&plat_type_container))
        .expect("Parsed int32_t");
    let test_type = Type::int(4, true);
    assert_eq!(test_type, parsed_type.ty);
}

struct OptionTextTypeParser;

impl TypeParser for OptionTextTypeParser {
    fn get_option_text(&self, option: TypeParserOption, value: &str) -> Option<String> {
        match (option, value) {
            (TypeParserOption::IncludeSystemTypes, "true") => Some("--option-text".to_string()),
            _ => None,
        }
    }

    fn preprocess_source_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<String, Vec<TypeParserError>> {
        Err(vec![])
    }

    fn parse_types_from_source_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<TypeParserResult, Vec<TypeParserError>> {
        Err(vec![])
    }

    fn parse_type_string_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<QualifiedNameAndType, Vec<TypeParserError>> {
        Err(vec![])
    }
}

#[test]
fn test_option_text() {
    let _session = Session::new().expect("Failed to initialize session");
    let (_, parser) = register_type_parser("option_text_type_parser", OptionTextTypeParser);
    assert_eq!(
        parser.get_option_text(TypeParserOption::IncludeSystemTypes, "true"),
        Some("--option-text".to_string())
    );
    assert_eq!(
        parser.get_option_text(TypeParserOption::IncludeSystemTypes, "maybe"),
        None
    );
}

#[test]
fn test_string_to_types() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").expect("windows-x86_64 exists");
    let plat_type_container = platform.type_container();
    let parser = CoreTypeParser::default();
    let parsed_type = parser
        .parse_types_from_source(
            TEST_TYPES,
            "test_file.h",
            &platform,
            Some(&plat_type_container),
            &[],
            &[],
            "",
        )
        .expect("Parsed types");
    assert_eq!(14, parsed_type.types.len());
}

#[test]
fn test_parse_error() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").expect("windows-x86_64 exists");
    let plat_type_container = platform.type_container();
    let parser = CoreTypeParser::default();
    let parser_error = parser
        .parse_type_string("AAAAA", &platform, Some(&plat_type_container))
        .expect_err("Parsing should fail!");
    assert_eq!(
        parser_error,
        vec![TypeParserError {
            severity: ErrorSeverity,
            message: "a type specifier is required for all declarations".to_string(),
            file_name: "string.hpp".to_string(),
            line: 1,
            column: 1
        }]
    );
}

struct CannedTypeParser;

impl TypeParser for CannedTypeParser {
    fn get_option_text(&self, _option: TypeParserOption, _value: &str) -> Option<String> {
        None
    }

    fn preprocess_source_with_settings(
        &self,
        source: &str,
        settings: &TypeParserSettings,
    ) -> Result<String, Vec<TypeParserError>> {
        Ok(format!(
            "{source}: {} options, {} include dirs",
            settings.options.len(),
            settings.include_dirs.len()
        ))
    }

    fn parse_types_from_source_with_settings(
        &self,
        _source: &str,
        settings: &TypeParserSettings,
    ) -> Result<TypeParserResult, Vec<TypeParserError>> {
        let name = format!(
            "{}: {} options, {} include dirs",
            settings.file_name,
            settings.options.len(),
            settings.include_dirs.len()
        );
        Ok(TypeParserResult {
            types: vec![ParsedType {
                name: name.into(),
                ty: Type::int(4, true),
                user: true,
            }],
            variables: vec![],
            functions: vec![],
        })
    }

    fn parse_type_string_with_settings(
        &self,
        source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<QualifiedNameAndType, Vec<TypeParserError>> {
        Ok(QualifiedNameAndType {
            name: source.into(),
            ty: Type::int(4, true),
        })
    }
}

#[test]
fn test_custom_parser_success() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").expect("windows-x86_64 exists");
    let plat_type_container = platform.type_container();
    let (_, parser) = register_type_parser("canned_type_parser", CannedTypeParser);

    let preprocessed = parser
        .preprocess_source(
            "int value;",
            "test_file.h",
            &platform,
            Some(&plat_type_container),
            &[],
            &[],
        )
        .expect("Preprocessed source");
    assert_eq!(preprocessed, "int value;: 0 options, 0 include dirs");

    let parsed_types = parser
        .parse_types_from_source(
            "int value;",
            "test_file.h",
            &platform,
            Some(&plat_type_container),
            &[],
            &[],
            "",
        )
        .expect("Parsed types");
    assert_eq!(
        parsed_types,
        TypeParserResult {
            types: vec![ParsedType {
                name: "test_file.h: 0 options, 0 include dirs".into(),
                ty: Type::int(4, true),
                user: true,
            }],
            variables: vec![],
            functions: vec![],
        }
    );

    let parsed_type = parser
        .parse_type_string("value_t", &platform, None)
        .expect("Parsed value_t");
    assert_eq!(parsed_type.name, "value_t".into());
    assert_eq!(Type::int(4, true), parsed_type.ty);
}

#[test]
fn test_platform_and_container_settings_wrappers() {
    let _session = Session::new().expect("Failed to initialize session");
    let empty = TypeContainer::empty();
    assert!(empty.parse_type_string("int *value", false).is_err());
    let platform = Platform::by_name("windows-x86_64").unwrap();
    let other_platform = Platform::by_name("windows-x86").unwrap();
    let mut settings = TypeParserSettings::new(&other_platform);
    settings.file_name = "wrapper.hpp".into();
    settings.options = vec!["-DSETTING_TYPE=int".to_string()];
    let output = platform
        .preprocess_source_with_settings("SETTING_TYPE value;", &settings)
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Preprocess with receiver platform");
    assert!(output.to_string_lossy().contains("int value;"));
    assert!(settings.existing_types.is_none());
    let result = platform
        .parse_types_from_source_with_settings("SETTING_TYPE* value;", &settings)
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Parse with receiver platform");
    assert_eq!(result.variables[0].ty.width(), 8);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.cpp");
    let filename = path.to_str().unwrap();
    std::fs::write(&path, "SETTING_TYPE* value;").unwrap();
    let result = platform
        .parse_types_from_source_file_with_settings(filename, Some(&settings))
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Parse file with receiver platform");
    assert_eq!(result.variables[0].ty.width(), 8);
    assert_eq!(settings.file_name, "wrapper.hpp");
    std::fs::write(&path, "int value;").unwrap();
    let result = platform
        .parse_types_from_source_file_with_settings(filename, None)
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Parse file with default settings");
    assert_eq!(result.variables[0].ty.width(), 4);
    let container = platform.type_container();
    let result = container
        .parse_type_string_with_settings("SETTING_TYPE* value", &settings)
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Parse with container platform");
    assert_eq!(result.ty.width(), 8);
    let result = container
        .parse_types_from_source_with_settings("SETTING_TYPE* value;", &settings)
        .map_err(|errors| errors.iter().collect::<Vec<_>>())
        .expect("Parse source with container platform");
    assert_eq!(result.variables[0].ty.width(), 8);
    assert_eq!(settings.platform, other_platform);
    assert_eq!(settings.file_name, "wrapper.hpp");
    assert_eq!(settings.options, vec!["-DSETTING_TYPE=int"]);
    let errors = platform
        .parse_types_from_source_with_settings("#error wrapper diagnostic", &settings)
        .expect_err("Invalid source must fail");
    let error = errors.iter().next().expect("Structured diagnostic");
    assert_eq!(error.file_name, "wrapper.hpp");
    assert!(error.line > 0);

    let error = platform
        .parse_types_from_source("#error first\n#error second\n", "wrapper.hpp", &[], "")
        .expect_err("Invalid source must fail");
    assert!(error.message.contains("wrapper.hpp:1:2 first"));
    assert!(error.message.contains("wrapper.hpp:2:2 second"));
    assert!(error.message.ends_with("2 errors generated."));
}

struct FailingTypeParser;

impl TypeParser for FailingTypeParser {
    fn get_option_text(&self, _option: TypeParserOption, _value: &str) -> Option<String> {
        None
    }

    fn preprocess_source_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<String, Vec<TypeParserError>> {
        Err(vec![])
    }

    fn parse_types_from_source_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<TypeParserResult, Vec<TypeParserError>> {
        Err(vec![])
    }

    fn parse_type_string_with_settings(
        &self,
        _source: &str,
        _settings: &TypeParserSettings,
    ) -> Result<QualifiedNameAndType, Vec<TypeParserError>> {
        Err(vec![TypeParserError::new(
            ErrorSeverity,
            "expected failure".to_string(),
            "string.hpp".to_string(),
            1,
            1,
        )])
    }
}

#[test]
fn test_custom_parser_error() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").expect("windows-x86_64 exists");
    register_type_parser("failing_type_parser", FailingTypeParser);
    let parser = CoreTypeParser::parser_by_name("failing_type_parser")
        .expect("Failed to get the failing type parser");
    let parser_error = parser
        .parse_type_string("int32_t", &platform, None)
        .expect_err("Parsing should fail!");
    assert_eq!(
        parser_error,
        vec![TypeParserError {
            severity: ErrorSeverity,
            message: "expected failure".to_string(),
            file_name: "string.hpp".to_string(),
            line: 1,
            column: 1
        }]
    );

    parser
        .preprocess_source("int32_t value;", "test_file.h", &platform, None, &[], &[])
        .expect_err("Preprocessing should fail!");
    parser
        .parse_types_from_source(
            "int32_t value;",
            "test_file.h",
            &platform,
            None,
            &[],
            &[],
            "",
        )
        .expect_err("Parsing should fail!");
}

#[test]
fn test_settings_properties() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").unwrap();
    let container = platform.type_container();
    let mut settings = TypeParserSettings::new(&platform);
    assert_eq!(settings.platform.name(), "windows-x86_64");
    assert!(settings.existing_types.is_none());
    assert!(settings.options.is_empty());
    assert!(settings.import_dependencies);
    settings.import_dependencies = false;
    settings.existing_types = Some(container.clone());
    settings.file_name = "settings.hpp".into();
    settings.options = vec!["-DVALUE=42".into()];
    settings.include_dirs = vec![PathBuf::from("/headers/with spaces")];
    settings.auto_type_source = "settings-test".into();
    assert_eq!(settings.file_name, "settings.hpp");
    assert!(settings.existing_types.is_some());
    assert_eq!(settings.options, vec!["-DVALUE=42"]);
    assert_eq!(
        settings.include_dirs,
        vec![PathBuf::from("/headers/with spaces")]
    );
    assert_eq!(settings.auto_type_source, "settings-test");
    assert!(!settings.import_dependencies);
    let mut copy = settings.clone();
    copy.file_name = "changed.hpp".into();
    copy.options.clear();
    assert_eq!(settings.file_name, "settings.hpp");
    assert_eq!(settings.options, vec!["-DVALUE=42"]);
    let other_platform = Platform::by_name("windows-x86").unwrap();
    settings.platform = other_platform.clone();
    settings.existing_types = None;
    settings.options = vec![];
    settings.include_dirs = vec![];
    assert_eq!(settings.platform.name(), "windows-x86");
    assert!(settings.existing_types.is_none());
    assert!(settings.options.is_empty());
    assert!(settings.include_dirs.is_empty());
}

#[test]
fn test_settings_parser_calls() {
    let _session = Session::new().expect("Failed to initialize session");
    let platform = Platform::by_name("windows-x86_64").unwrap();
    let (_, parser) = register_type_parser("settings_canned_parser", CannedTypeParser);
    let mut settings = TypeParserSettings::new(&platform);
    settings.file_name = "settings.hpp".into();
    settings.options = vec!["-DVALUE=42".into()];
    settings.include_dirs = vec![PathBuf::from("/headers")];
    assert_eq!(
        parser
            .preprocess_source_with_settings("source", &settings)
            .unwrap(),
        "source: 1 options, 1 include dirs",
    );
    let result = parser
        .parse_types_from_source_with_settings("source", &settings)
        .unwrap();
    assert_eq!(
        result.types[0].name,
        "settings.hpp: 1 options, 1 include dirs".into()
    );
    let result = parser
        .parse_type_string_with_settings("value", &settings)
        .unwrap();
    assert_eq!(result.name, "value".into());
    let clang = CoreTypeParser::parser_by_name("ClangTypeParser").unwrap();
    settings.options = vec!["-DSETTING_TYPE=int".into()];
    let result = clang
        .parse_type_string_with_settings("SETTING_TYPE value", &settings)
        .unwrap();
    assert_eq!(result.name, "value".into());
    assert_eq!(result.ty, Type::int(4, true));
}
