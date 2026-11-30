// TODO: Add these!
// The `TypeContainer` class should not generally be instantiated directly. Instances
// can be retrieved from the following properties and methods in the API:
// * [BinaryView::type_container]
// * [BinaryView::auto_type_container]
// * [BinaryView::user_type_container]
// * [Platform::type_container]
// * [TypeLibrary::type_container]
// * [DebugInfo::get_type_container]

use crate::platform::Platform;
use crate::progress::{NoProgressCallback, ProgressCallback};
use crate::rc::{Array, Ref};
use crate::string::{raw_to_string, BnString, IntoCStr};
use crate::types::{QualifiedName, QualifiedNameAndType, Type, TypeParserError, TypeParserResult, TypeParserSettings};
use binaryninjacore_sys::*;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt::{Debug, Formatter};
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::path::PathBuf;

pub type TypeContainerType = BNTypeContainerType;

/// A `TypeContainer` is a generic interface to access various Binary Ninja models
/// that contain types. Types are stored with both a unique id and a unique name.
///
/// Type containers are not reference counted. A container is only valid while the object that
/// provides it is alive.
#[repr(transparent)]
pub struct TypeContainer {
    pub handle: NonNull<BNTypeContainer>,
}

impl TypeContainer {
    /// Takes ownership of `handle` and frees it on drop.
    pub(crate) unsafe fn from_raw(handle: NonNull<BNTypeContainer>) -> Self {
        Self { handle }
    }

    /// Wraps a `handle` that core lends for the duration of a callback. The wrapper never frees it.
    pub(crate) unsafe fn from_lent_raw(handle: NonNull<BNTypeContainer>) -> ManuallyDrop<Self> {
        ManuallyDrop::new(Self { handle })
    }

    /// Get an empty type container that contains no types (immutable)
    pub fn empty() -> TypeContainer {
        let result = unsafe { BNGetEmptyTypeContainer() };
        unsafe { Self::from_raw(NonNull::new(result).unwrap()) }
    }

    /// Get an id string for the Type Container. This will be unique within a given
    /// analysis session, but may not be globally unique.
    pub fn id(&self) -> String {
        let result = unsafe { BNTypeContainerGetId(self.handle.as_ptr()) };
        assert!(!result.is_null());
        unsafe { BnString::into_string(result) }
    }

    /// Get a user-friendly name for the Type Container.
    pub fn name(&self) -> String {
        let result = unsafe { BNTypeContainerGetName(self.handle.as_ptr()) };
        assert!(!result.is_null());
        unsafe { BnString::into_string(result) }
    }

    /// Get the type of underlying model the Type Container is accessing.
    pub fn container_type(&self) -> TypeContainerType {
        unsafe { BNTypeContainerGetType(self.handle.as_ptr()) }
    }

    /// If the Type Container supports mutable operations (add, rename, delete)
    pub fn is_mutable(&self) -> bool {
        unsafe { BNTypeContainerIsMutable(self.handle.as_ptr()) }
    }

    /// Get the Platform object associated with this Type Container. All Type Containers
    /// have exactly one associated Platform (as opposed to, e.g. Type Libraries).
    pub fn platform(&self) -> Ref<Platform> {
        let result = unsafe { BNTypeContainerGetPlatform(self.handle.as_ptr()) };
        assert!(!result.is_null());
        unsafe { Platform::ref_from_raw(result) }
    }

    /// Add or update types to a Type Container. If the Type Container already contains
    /// a type with the same name as a type being added, the existing type will be
    /// replaced with the definition given to this function, and references will be
    /// updated in the source model.
    pub fn add_types<I, T>(&self, types: I) -> bool
    where
        I: IntoIterator<Item = T>,
        T: Into<QualifiedNameAndType>,
    {
        self.add_types_with_progress(types, NoProgressCallback)
    }

    pub fn add_types_with_progress<I, T, P>(&self, types: I, mut progress: P) -> bool
    where
        I: IntoIterator<Item = T>,
        T: Into<QualifiedNameAndType>,
        P: ProgressCallback,
    {
        // TODO: I dislike how this iter unzip looks like... but its how to avoid allocating again...
        let (raw_names, mut raw_types): (Vec<BNQualifiedName>, Vec<_>) = types
            .into_iter()
            .map(|t| {
                let t = t.into();
                // Leaked to be freed after the call to core.
                (
                    QualifiedName::into_raw(t.name),
                    unsafe { Ref::into_raw(t.ty) }.handle,
                )
            })
            .unzip();

        let mut result_names = std::ptr::null_mut();
        let mut result_ids = std::ptr::null_mut();
        let mut result_count = 0;

        let success = unsafe {
            BNTypeContainerAddTypes(
                self.handle.as_ptr(),
                raw_names.as_ptr(),
                raw_types.as_mut_ptr(),
                raw_types.len(),
                Some(P::cb_progress_callback),
                &mut progress as *mut P as *mut c_void,
                &mut result_names,
                &mut result_ids,
                &mut result_count,
            )
        };

        for name in raw_names {
            QualifiedName::free_raw(name);
        }
        for ty in raw_types {
            let _ = unsafe { Type::ref_from_raw(ty) };
        }
        success
    }

    /// Rename a type in the Type Container. All references to this type will be updated
    /// (by id) to use the new name.
    ///
    /// Returns true if the type was renamed.
    pub fn rename_type<T: Into<QualifiedName>>(&self, name: T, type_id: &str) -> bool {
        let type_id = type_id.to_cstr();
        let raw_name = QualifiedName::into_raw(name.into());
        let success =
            unsafe { BNTypeContainerRenameType(self.handle.as_ptr(), type_id.as_ptr(), &raw_name) };
        QualifiedName::free_raw(raw_name);
        success
    }

    /// Delete a type in the Type Container. Behavior of references to this type is
    /// not specified and you may end up with broken references if any still exist.
    ///
    /// Returns true if the type was deleted.
    pub fn delete_type(&self, type_id: &str) -> bool {
        let type_id = type_id.to_cstr();
        unsafe { BNTypeContainerDeleteType(self.handle.as_ptr(), type_id.as_ptr()) }
    }

    /// Get the unique id of the type in the Type Container with the given name.
    ///
    /// If no type with that name exists, returns None.
    pub fn type_id<T: Into<QualifiedName>>(&self, name: T) -> Option<String> {
        let mut result = std::ptr::null_mut();
        let raw_name = QualifiedName::into_raw(name.into());
        let success =
            unsafe { BNTypeContainerGetTypeId(self.handle.as_ptr(), &raw_name, &mut result) };
        QualifiedName::free_raw(raw_name);
        success.then(|| unsafe { BnString::into_string(result) })
    }

    /// Get the unique name of the type in the Type Container with the given id.
    ///
    /// If no type with that id exists, returns None.
    pub fn type_name(&self, type_id: &str) -> Option<QualifiedName> {
        let type_id = type_id.to_cstr();
        let mut result = BNQualifiedName::default();
        let success = unsafe {
            BNTypeContainerGetTypeName(self.handle.as_ptr(), type_id.as_ptr(), &mut result)
        };
        success.then(|| QualifiedName::from_owned_raw(result))
    }

    /// Get the definition of the type in the Type Container with the given id.
    ///
    /// If no type with that id exists, returns None.
    pub fn type_by_id(&self, type_id: &str) -> Option<Ref<Type>> {
        let type_id = type_id.to_cstr();
        let mut result = std::ptr::null_mut();
        let success = unsafe {
            BNTypeContainerGetTypeById(self.handle.as_ptr(), type_id.as_ptr(), &mut result)
        };
        success.then(|| unsafe { Type::ref_from_raw(result) })
    }

    /// Get the definition of the type in the Type Container with the given name.
    ///
    /// If no type with that name exists, returns None.
    pub fn type_by_name<T: Into<QualifiedName>>(&self, name: T) -> Option<Ref<Type>> {
        let mut result = std::ptr::null_mut();
        let raw_name = QualifiedName::into_raw(name.into());
        let success =
            unsafe { BNTypeContainerGetTypeByName(self.handle.as_ptr(), &raw_name, &mut result) };
        QualifiedName::free_raw(raw_name);
        success.then(|| unsafe { Type::ref_from_raw(result) })
    }

    /// Get a mapping of all types in a Type Container.
    pub fn types(&self) -> Option<HashMap<String, (QualifiedName, Ref<Type>)>> {
        let mut type_ids = std::ptr::null_mut();
        let mut type_names = std::ptr::null_mut();
        let mut type_types = std::ptr::null_mut();
        let mut type_count = 0;
        let success = unsafe {
            BNTypeContainerGetTypes(
                self.handle.as_ptr(),
                &mut type_ids,
                &mut type_names,
                &mut type_types,
                &mut type_count,
            )
        };
        success.then(|| unsafe {
            let raw_ids = std::slice::from_raw_parts(type_ids, type_count);
            let raw_names = std::slice::from_raw_parts(type_names, type_count);
            let raw_types = std::slice::from_raw_parts(type_types, type_count);
            let mut map = HashMap::new();
            for (idx, raw_id) in raw_ids.iter().enumerate() {
                let id = raw_to_string(*raw_id).expect("Valid string");
                // Take the qualified name as a ref as the name should not be freed.
                let name = QualifiedName::from_raw(&raw_names[idx]);
                // Take the type as an owned ref, as the returned type was not already incremented.
                let ty = Type::from_raw(raw_types[idx]).to_owned();
                map.insert(id, (name, ty));
            }
            BNFreeStringList(type_ids, type_count);
            BNFreeTypeNameList(type_names, type_count);
            BNFreeTypeList(type_types, type_count);
            map
        })
    }

    /// Get all type ids in a Type Container.
    pub fn type_ids(&self) -> Option<Array<BnString>> {
        let mut type_ids = std::ptr::null_mut();
        let mut type_count = 0;
        let success = unsafe {
            BNTypeContainerGetTypeIds(self.handle.as_ptr(), &mut type_ids, &mut type_count)
        };
        success.then(|| unsafe { Array::new(type_ids, type_count, ()) })
    }

    /// Get all type names in a Type Container.
    pub fn type_names(&self) -> Option<Array<QualifiedName>> {
        let mut type_ids = std::ptr::null_mut();
        let mut type_count = 0;
        let success = unsafe {
            BNTypeContainerGetTypeNames(self.handle.as_ptr(), &mut type_ids, &mut type_count)
        };
        success.then(|| unsafe { Array::new(type_ids, type_count, ()) })
    }

    /// Get a mapping of all type ids and type names in a Type Container.
    pub fn type_names_and_ids(&self) -> Option<(Array<BnString>, Array<QualifiedName>)> {
        let mut type_ids = std::ptr::null_mut();
        let mut type_names = std::ptr::null_mut();
        let mut type_count = 0;
        let success = unsafe {
            BNTypeContainerGetTypeNamesAndIds(
                self.handle.as_ptr(),
                &mut type_ids,
                &mut type_names,
                &mut type_count,
            )
        };
        success.then(|| unsafe {
            let ids = Array::new(type_ids, type_count, ());
            let names = Array::new(type_names, type_count, ());
            (ids, names)
        })
    }

    /// Parse a single type and name from a string containing their definition, with
    /// knowledge of the types in the Type Container.
    ///
    /// * `source` - Source code to parse
    /// * `import_dependencies` - If Type Library / Type Archive types should be imported during parsing
    pub fn parse_type_string(
        &self,
        source: &str,
        import_dependencies: bool,
    ) -> Result<QualifiedNameAndType, Array<TypeParserError>> {
        let mut settings = TypeParserSettings::default();
        settings.file_name = "string.hpp".into();
        settings.import_dependencies = import_dependencies;
        self.parse_type_string_with_settings(source, &settings)
    }

    pub fn parse_type_string_with_settings(
        &self, source: &str, settings: &TypeParserSettings,
    ) -> Result<QualifiedNameAndType, Array<TypeParserError>> {
        let source = source.to_cstr();
        let mut result = BNQualifiedNameAndType::default();
        let mut errors = std::ptr::null_mut();
        let mut error_count = 0;
        let success = settings.with_api_object(|settings| unsafe {
            BNTypeContainerParseTypeString(
                self.handle.as_ptr(),
                source.as_ptr(),
                settings,
                &mut result,
                &mut errors,
                &mut error_count,
            )
        });
        assert!(!errors.is_null());
        let errors = unsafe { Array::new(errors, error_count, ()) };
        if success {
            Ok(QualifiedNameAndType::from_owned_raw(result))
        } else {
            unsafe { BNFreeQualifiedNameAndType(&mut result) };
            Err(errors)
        }
    }

    /// Parse an entire block of source into types, variables, and functions, with
    /// knowledge of the types in the Type Container.
    ///
    /// * `source` - Source code to parse
    /// * `file_name` - Name of the file containing the source (optional: exists on disk)
    /// * `options` - String arguments to pass as options, e.g. command line arguments
    /// * `include_dirs` - List of directories to include in the header search path
    /// * `auto_type_source` - Source of types if used for automatically generated types
    /// * `import_dependencies` - If Type Library / Type Archive types should be imported during parsing
    pub fn parse_types_from_source<O, I>(
        &self,
        source: &str,
        filename: &str,
        options: O,
        include_directories: I,
        auto_type_source: &str,
        import_dependencies: bool,
    ) -> Result<TypeParserResult, Array<TypeParserError>>
    where
        O: IntoIterator<Item = String>,
        I: IntoIterator<Item = String>,
    {
        let mut settings = TypeParserSettings::default();
        settings.file_name = filename.into();
        settings.options = options.into_iter().collect();
        settings.include_dirs = include_directories.into_iter().map(PathBuf::from).collect();
        settings.auto_type_source = auto_type_source.into();
        settings.import_dependencies = import_dependencies;
        self.parse_types_from_source_with_settings(source, &settings)
    }

    pub fn parse_types_from_source_with_settings(
        &self, source: &str, settings: &TypeParserSettings,
    ) -> Result<TypeParserResult, Array<TypeParserError>> {
        let source = source.to_cstr();
        let mut raw_result = BNTypeParserResult::default();
        let mut errors = std::ptr::null_mut();
        let mut error_count = 0;
        let success = settings.with_api_object(|settings| unsafe {
            BNTypeContainerParseTypesFromSource(
                self.handle.as_ptr(),
                source.as_ptr(),
                settings,
                &mut raw_result,
                &mut errors,
                &mut error_count,
            )
        });
        assert!(!errors.is_null());
        let errors = unsafe { Array::new(errors, error_count, ()) };
        let result = success.then(|| TypeParserResult::from_raw(&raw_result));
        // Core allocates the result whether or not parsing succeeds.
        TypeParserResult::free_raw(raw_result);
        result.ok_or(errors)
    }
}

impl Debug for TypeContainer {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypeContainer")
            .field("id", &self.id())
            .field("name", &self.name())
            .field("container_type", &self.container_type())
            .field("is_mutable", &self.is_mutable())
            .field("type_names", &self.type_names().unwrap().to_vec())
            .finish()
    }
}

impl Drop for TypeContainer {
    fn drop(&mut self) {
        unsafe { BNFreeTypeContainer(self.handle.as_ptr()) }
    }
}

impl Clone for TypeContainer {
    fn clone(&self) -> Self {
        unsafe {
            let cloned_ptr = NonNull::new(BNDuplicateTypeContainer(self.handle.as_ptr()));
            Self {
                handle: cloned_ptr.unwrap(),
            }
        }
    }
}
