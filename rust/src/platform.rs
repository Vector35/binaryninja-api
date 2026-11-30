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

//! A [`Platform`] models the information related to the execution environment of the binary.

use crate::{
    architecture::{Architecture, CoreArchitecture},
    calling_convention::CoreCallingConvention,
    rc::*,
    string::*,
    types::{
        QualifiedName, QualifiedNameAndType, Type, TypeContainer, TypeLibrary, TypeParserError,
        TypeParserErrorSeverity, TypeParserResult,
    },
};
use binaryninjacore_sys::*;
use std::fmt::Debug;
use std::ptr::NonNull;
use std::{borrow::Borrow, ffi, ptr};

/// A platform describes the target [`CoreArchitecture`] and platform-specific information such as
/// the calling conventions and generic types (think `HRESULT` on Windows).
#[derive(PartialEq, Eq, Hash)]
pub struct Platform {
    pub(crate) handle: *mut BNPlatform,
}

unsafe impl Send for Platform {}
unsafe impl Sync for Platform {}

/// A syscall ABI registered on a platform. Namespace 0 is the legacy `default` namespace.
#[derive(Debug)]
pub struct SystemCallNamespaceInfo {
    pub id: u32,
    pub name: String,
    pub calling_convention: Option<Ref<CoreCallingConvention>>,
}

/// Optional resolved metadata on a syscall lowered from an architectural exception.
#[derive(Debug)]
pub struct SystemCallContext {
    pub platform: Ref<Platform>,
    pub calling_convention: Option<Ref<CoreCallingConvention>>,
    pub namespace: u32,
    pub discriminator: Option<u64>,
    pub service_lookup: bool,
    pub explicitly_selected_convention: bool,
    pub forward_arguments: bool,
    pub immediate: u64,
}

impl SystemCallContext {
    pub(crate) unsafe fn from_raw(raw: BNSystemCallContext) -> Self {
        let platform = Platform::ref_from_raw(raw.platform);
        let calling_convention = (!raw.callingConvention.is_null()).then(|| {
            CoreCallingConvention::ref_from_raw(
                raw.callingConvention,
                CoreArchitecture::from_raw(BNGetCallingConventionArchitecture(raw.callingConvention)),
            )
        });
        Self {
            platform,
            calling_convention,
            namespace: raw.nameSpace,
            discriminator: raw.hasExceptionOrigin.then_some(raw.discriminator),
            service_lookup: raw.serviceLookup,
            explicitly_selected_convention: raw.explicitlySelectedConvention,
            forward_arguments: raw.forwardArguments,
            immediate: raw.immediate,
        }
    }
}

macro_rules! cc_func {
    ($get_name:ident, $get_api:ident, $set_name:ident, $set_api:ident) => {
        pub fn $get_name(&self) -> Option<Ref<CoreCallingConvention>> {
            let arch = self.arch();

            unsafe {
                let cc = $get_api(self.handle);

                if cc.is_null() {
                    None
                } else {
                    Some(CoreCallingConvention::ref_from_raw(
                        cc,
                        arch.as_ref().handle(),
                    ))
                }
            }
        }

        pub fn $set_name(&self, cc: &CoreCallingConvention) {
            let arch = self.arch();

            assert!(
                cc.arch_handle.borrow().as_ref().handle == arch.handle,
                "use of calling convention with non-matching Platform architecture!"
            );

            unsafe {
                $set_api(self.handle, cc.handle);
            }
        }
    };
}

impl Platform {
    pub unsafe fn from_raw(handle: *mut BNPlatform) -> Self {
        debug_assert!(!handle.is_null());
        Self { handle }
    }

    pub(crate) unsafe fn ref_from_raw(handle: *mut BNPlatform) -> Ref<Self> {
        debug_assert!(!handle.is_null());
        Ref::new(Self { handle })
    }

    pub fn by_name(name: &str) -> Option<Ref<Self>> {
        let raw_name = name.to_cstr();
        unsafe {
            let res = BNGetPlatformByName(raw_name.as_ptr());

            if res.is_null() {
                None
            } else {
                Some(Self::ref_from_raw(res))
            }
        }
    }

    pub fn list_all() -> Array<Platform> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformList(&mut count);

            Array::new(handles, count, ())
        }
    }

    pub fn list_by_arch(arch: &CoreArchitecture) -> Array<Platform> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformListByArchitecture(arch.handle, &mut count);

            Array::new(handles, count, ())
        }
    }

    pub fn list_by_os(name: &str) -> Array<Platform> {
        let raw_name = name.to_cstr();

        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformListByOS(raw_name.as_ptr(), &mut count);

            Array::new(handles, count, ())
        }
    }

    pub fn list_by_os_and_arch(name: &str, arch: &CoreArchitecture) -> Array<Platform> {
        let raw_name = name.to_cstr();

        unsafe {
            let mut count = 0;
            let handles =
                BNGetPlatformListByOSAndArchitecture(raw_name.as_ptr(), arch.handle, &mut count);

            Array::new(handles, count, ())
        }
    }

    pub fn list_available_os() -> Array<BnString> {
        unsafe {
            let mut count = 0;
            let list = BNGetPlatformOSList(&mut count);

            Array::new(list, count, ())
        }
    }

    pub fn new<A: Architecture>(arch: &A, name: &str) -> Ref<Self> {
        let name = name.to_cstr();
        unsafe {
            let handle = BNCreatePlatform(arch.as_ref().handle, name.as_ptr());
            assert!(!handle.is_null());
            Ref::new(Self { handle })
        }
    }

    pub fn name(&self) -> String {
        unsafe {
            let raw_name = BNGetPlatformName(self.handle);
            BnString::into_string(raw_name)
        }
    }

    pub fn arch(&self) -> CoreArchitecture {
        unsafe { CoreArchitecture::from_raw(BNGetPlatformArchitecture(self.handle)) }
    }

    /// Get the address size of the platform, this is typically the same as the architecture's address size,
    /// but some platforms like Linux x86_64 x32 ABI have differing address sizes from architecture.
    pub fn address_size(&self) -> usize {
        unsafe { BNGetPlatformAddressSize(self.handle) }
    }

    pub fn type_container(&self) -> TypeContainer {
        let type_container_ptr = NonNull::new(unsafe { BNGetPlatformTypeContainer(self.handle) });
        unsafe { TypeContainer::from_raw(type_container_ptr.unwrap()) }
    }

    /// Get all the type libraries that have been registered with the name.
    ///
    /// NOTE: This is a list because libraries can have `alternate_names`, use [`Platform::get_type_library_by_name`]
    /// if you want to get _the_ type library with that name, skipping alternate names.
    pub fn get_type_libraries_by_name(&self, name: &str) -> Array<TypeLibrary> {
        let mut count = 0;
        let name = name.to_cstr();
        let result =
            unsafe { BNGetPlatformTypeLibrariesByName(self.handle, name.as_ptr(), &mut count) };
        assert!(!result.is_null());
        unsafe { Array::new(result, count, ()) }
    }

    /// Get the type library with the given name.
    ///
    /// NOTE: This finds the first type library that has the given name, skipping alternate names.
    pub fn get_type_library_by_name(&self, name: &str) -> Option<Ref<TypeLibrary>> {
        let libraries = self.get_type_libraries_by_name(name);
        libraries
            .iter()
            .find(|lib| lib.name() == name)
            .map(|lib| lib.to_owned())
    }

    pub fn register_os(&self, os: &str) {
        let os = os.to_cstr();
        unsafe {
            BNRegisterPlatform(os.as_ptr(), self.handle);
        }
    }

    cc_func!(
        get_default_calling_convention,
        BNGetPlatformDefaultCallingConvention,
        set_default_calling_convention,
        BNRegisterPlatformDefaultCallingConvention
    );

    cc_func!(
        get_cdecl_calling_convention,
        BNGetPlatformCdeclCallingConvention,
        set_cdecl_calling_convention,
        BNRegisterPlatformCdeclCallingConvention
    );

    cc_func!(
        get_stdcall_calling_convention,
        BNGetPlatformStdcallCallingConvention,
        set_stdcall_calling_convention,
        BNRegisterPlatformStdcallCallingConvention
    );

    cc_func!(
        get_fastcall_calling_convention,
        BNGetPlatformFastcallCallingConvention,
        set_fastcall_calling_convention,
        BNRegisterPlatformFastcallCallingConvention
    );

    pub fn get_syscall_convention(&self) -> Option<Ref<CoreCallingConvention>> {
        self.syscall_convention_in_namespace(0)
    }

    pub fn set_syscall_convention(&self, cc: &CoreCallingConvention) {
        assert!(
            self.set_syscall_convention_in_namespace(0, Some(cc)),
            "use of calling convention with non-matching Platform architecture!"
        );
    }

    /// Return an owned snapshot, including namespace 0. Conventions are independently retained.
    pub fn syscall_namespaces(&self) -> Vec<SystemCallNamespaceInfo> {
        unsafe {
            let mut count = 0;
            let list = BNGetPlatformSystemCallNamespaces(self.handle, &mut count);
            let arch = self.arch();
            let result = (0..count)
                .map(|i| {
                    let ns = &*list.add(i);
                    SystemCallNamespaceInfo {
                        id: ns.id,
                        name: raw_to_string(ns.name).unwrap(),
                        calling_convention: if ns.callingConvention.is_null() {
                            None
                        } else {
                            Some(CoreCallingConvention::ref_from_raw(
                                BNNewCallingConventionReference(ns.callingConvention),
                                arch,
                            ))
                        },
                    }
                })
                .collect();
            BNFreeSystemCallNamespaceList(list, count);
            result
        }
    }

    /// Register before analysis. Rejects duplicate IDs/names, empty names, and mismatched architectures.
    /// Namespace 0 already exists. Does not add the convention to heuristic conventions.
    pub fn register_syscall_namespace(
        &self,
        id: u32,
        name: &str,
        cc: Option<&CoreCallingConvention>,
    ) -> bool {
        let name = name.to_cstr();
        unsafe {
            BNRegisterPlatformSystemCallNamespace(
                self.handle,
                id,
                name.as_ptr(),
                cc.map_or(ptr::null_mut(), |cc| cc.handle),
            )
        }
    }

    /// Unknown namespaces and namespaces without a convention return None.
    pub fn syscall_convention_in_namespace(&self, id: u32) -> Option<Ref<CoreCallingConvention>> {
        unsafe {
            let cc = BNGetPlatformSystemCallConventionInNamespace(self.handle, id);
            if cc.is_null() {
                None
            } else {
                Some(CoreCallingConvention::ref_from_raw(cc, self.arch()))
            }
        }
    }

    /// Set or clear a convention before analysis. Rejects unknown IDs and mismatched architectures.
    pub fn set_syscall_convention_in_namespace(
        &self,
        id: u32,
        cc: Option<&CoreCallingConvention>,
    ) -> bool {
        unsafe {
            BNSetPlatformSystemCallConventionInNamespace(
                self.handle,
                id,
                cc.map_or(ptr::null_mut(), |cc| cc.handle),
            )
        }
    }

    /// Register a calling convention with the platform, adding it to [`Platform::calling_conventions`].
    ///
    /// Unlike [`Platform::set_default_calling_convention`] and the other role setters, this does not
    /// assign the calling convention to a role, it only makes it available on the platform.
    ///
    /// # Panics
    ///
    /// Panics if the calling convention's architecture does not match the platform's architecture.
    pub fn register_calling_convention(&self, cc: &CoreCallingConvention) {
        let arch = self.arch();

        assert_eq!(
            cc.arch_handle.handle, arch.handle,
            "use of calling convention with non-matching Platform architecture!"
        );

        unsafe {
            BNRegisterPlatformCallingConvention(self.handle, cc.handle);
        }
    }

    pub fn calling_conventions(&self) -> Array<CoreCallingConvention> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformCallingConventions(self.handle, &mut count);
            Array::new(handles, count, self.arch())
        }
    }

    pub fn types(&self) -> Array<QualifiedNameAndType> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformTypes(self.handle, &mut count);
            Array::new(handles, count, ())
        }
    }

    pub fn variables(&self) -> Array<QualifiedNameAndType> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformVariables(self.handle, &mut count);
            Array::new(handles, count, ())
        }
    }

    pub fn functions(&self) -> Array<QualifiedNameAndType> {
        unsafe {
            let mut count = 0;
            let handles = BNGetPlatformFunctions(self.handle, &mut count);
            Array::new(handles, count, ())
        }
    }

    pub fn function_by_name<T: Into<QualifiedName>>(
        &self,
        name: T,
        exact_match: bool,
    ) -> Option<Ref<Type>> {
        let mut raw_name = QualifiedName::into_raw(name.into());
        unsafe {
            let type_handle = BNGetPlatformFunctionByName(self.handle, &mut raw_name, exact_match);
            QualifiedName::free_raw(raw_name);
            if type_handle.is_null() {
                return None;
            }
            Some(Type::ref_from_raw(type_handle))
        }
    }

    /// Return service numbers and definitions, without falling back to namespace 0.
    pub fn syscalls_in_namespace(&self, id: u32) -> Vec<(u32, QualifiedNameAndType)> {
        unsafe {
            let mut count = 0;
            let list = BNGetPlatformSystemCallsInNamespace(self.handle, id, &mut count);
            let result = (0..count)
                .map(|i| {
                    let call = &*list.add(i);
                    (
                        call.number,
                        QualifiedNameAndType {
                            name: QualifiedName::from_raw(&call.name),
                            ty: Type::ref_from_raw(BNNewTypeReference(call.type_)),
                        },
                    )
                })
                .collect();
            BNFreeSystemCallList(list, count);
            result
        }
    }

    /// Define or replace a service before analysis. Requires an existing namespace and a function type.
    pub fn define_syscall_in_namespace<T: Into<QualifiedName>>(
        &self,
        id: u32,
        number: u32,
        name: T,
        ty: &Type,
    ) -> bool {
        let mut name = QualifiedName::into_raw(name.into());
        unsafe {
            let result = BNDefinePlatformSystemCallInNamespace(
                self.handle,
                id,
                number,
                &mut name,
                ty.handle,
            );
            QualifiedName::free_raw(name);
            result
        }
    }

    /// Missing services have empty names; another namespace is never used as a fallback.
    pub fn syscall_name_in_namespace(&self, id: u32, number: u32) -> BnString {
        unsafe {
            BnString::from_raw(BNGetPlatformSystemCallNameInNamespace(
                self.handle,
                id,
                number,
            ))
        }
    }

    pub fn syscall_type_in_namespace(&self, id: u32, number: u32) -> Option<Ref<Type>> {
        unsafe {
            let ty = BNGetPlatformSystemCallTypeInNamespace(self.handle, id, number);
            if ty.is_null() {
                None
            } else {
                Some(Type::ref_from_raw(ty))
            }
        }
    }

    // TODO: Documentation, specifically how this differs from the TypeParser impl
    pub fn preprocess_source(
        &self,
        source: &str,
        file_name: &str,
        include_dirs: &[BnString],
    ) -> Result<BnString, TypeParserError> {
        let source_cstr = BnString::new(source);
        let file_name_cstr = BnString::new(file_name);

        let mut result = ptr::null_mut();
        let mut error_string = ptr::null_mut();
        let success = unsafe {
            BNPreprocessSource(
                source_cstr.as_ptr(),
                file_name_cstr.as_ptr(),
                &mut result,
                &mut error_string,
                include_dirs.as_ptr() as *mut *const ffi::c_char,
                include_dirs.len(),
            )
        };

        // Core allocates the output and the error text whether or not preprocessing succeeds.
        assert!(!result.is_null());
        assert!(!error_string.is_null());
        let result = unsafe { BnString::from_raw(result) };
        let error_string = unsafe { BnString::into_string(error_string) };
        if success {
            Ok(result)
        } else {
            Err(TypeParserError::new(
                TypeParserErrorSeverity::FatalSeverity,
                error_string,
                file_name.to_string(),
                0,
                0,
            ))
        }
    }

    // TODO: Documentation, specifically how this differs from the TypeParser impl
    pub fn parse_types_from_source(
        &self,
        src: &str,
        filename: &str,
        include_dirs: &[BnString],
        auto_type_source: &str,
    ) -> Result<TypeParserResult, TypeParserError> {
        let source_cstr = BnString::new(src);
        let file_name_cstr = BnString::new(filename);
        let auto_type_source = BnString::new(auto_type_source);

        let mut raw_result = BNTypeParserResult::default();
        let mut error_string = ptr::null_mut();
        let success = unsafe {
            BNParseTypesFromSource(
                self.handle,
                source_cstr.as_ptr(),
                file_name_cstr.as_ptr(),
                &mut raw_result,
                &mut error_string,
                include_dirs.as_ptr() as *mut *const ffi::c_char,
                include_dirs.len(),
                auto_type_source.as_ptr(),
            )
        };

        // Core allocates the result and the error text whether or not parsing succeeds.
        assert!(!error_string.is_null());
        let error_string = unsafe { BnString::into_string(error_string) };
        let result = success.then(|| TypeParserResult::from_raw(&raw_result));
        TypeParserResult::free_raw(raw_result);
        result.ok_or_else(|| {
            TypeParserError::new(
                TypeParserErrorSeverity::FatalSeverity,
                error_string,
                filename.to_string(),
                0,
                0,
            )
        })
    }

    // TODO: Documentation, specifically how this differs from the TypeParser impl
    pub fn parse_types_from_source_file(
        &self,
        filename: &str,
        include_dirs: &[BnString],
        auto_type_source: &str,
    ) -> Result<TypeParserResult, TypeParserError> {
        let file_name_cstr = BnString::new(filename);
        let auto_type_source = BnString::new(auto_type_source);

        let mut raw_result = BNTypeParserResult::default();
        let mut error_string = ptr::null_mut();
        let success = unsafe {
            BNParseTypesFromSourceFile(
                self.handle,
                file_name_cstr.as_ptr(),
                &mut raw_result,
                &mut error_string,
                include_dirs.as_ptr() as *mut *const ffi::c_char,
                include_dirs.len(),
                auto_type_source.as_ptr(),
            )
        };

        // Core allocates the result and the error text whether or not parsing succeeds.
        assert!(!error_string.is_null());
        let error_string = unsafe { BnString::into_string(error_string) };
        let result = success.then(|| TypeParserResult::from_raw(&raw_result));
        TypeParserResult::free_raw(raw_result);
        result.ok_or_else(|| {
            TypeParserError::new(
                TypeParserErrorSeverity::FatalSeverity,
                error_string,
                filename.to_string(),
                0,
                0,
            )
        })
    }
}

impl Debug for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Platform")
            .field("name", &self.name())
            .field("arch", &self.arch().name())
            .finish()
    }
}

impl ToOwned for Platform {
    type Owned = Ref<Self>;

    fn to_owned(&self) -> Self::Owned {
        unsafe { RefCountable::inc_ref(self) }
    }
}

unsafe impl RefCountable for Platform {
    unsafe fn inc_ref(handle: &Self) -> Ref<Self> {
        Ref::new(Self {
            handle: BNNewPlatformReference(handle.handle),
        })
    }

    unsafe fn dec_ref(handle: &Self) {
        BNFreePlatform(handle.handle);
    }
}

impl CoreArrayProvider for Platform {
    type Raw = *mut BNPlatform;
    type Context = ();
    type Wrapped<'a> = Guard<'a, Platform>;
}

unsafe impl CoreArrayProviderInner for Platform {
    unsafe fn free(raw: *mut Self::Raw, count: usize, _context: &Self::Context) {
        BNFreePlatformList(raw, count);
    }

    unsafe fn wrap_raw<'a>(raw: &'a Self::Raw, context: &'a Self::Context) -> Self::Wrapped<'a> {
        debug_assert!(!raw.is_null());
        Guard::new(Self::from_raw(*raw), context)
    }
}

/// Declarative exception rules are copied into core; lookups do not call back into the plugin.
pub use binaryninjacore_sys::{
    BNExceptionContinuation as ExceptionContinuation, BNExceptionModel as ExceptionModel,
    BNExceptionModelKind as ExceptionModelKind, BNExceptionModelRule as ExceptionModelRule,
};

impl Platform {
    pub fn set_exception_model(&self, rule: ExceptionModelRule) -> bool {
        unsafe { BNSetPlatformExceptionModel(self.handle, &rule) }
    }

    pub fn remove_exception_model(&self, discriminator: u64, mask: u64) -> bool {
        self.remove_exception_model_with_immediate_rule(discriminator, mask, 0, 0)
    }

    pub fn remove_exception_model_with_immediate_rule(
        &self,
        discriminator: u64,
        mask: u64,
        immediate: u64,
        immediate_mask: u64,
    ) -> bool {
        unsafe {
            BNRemovePlatformExceptionModel(
                self.handle,
                discriminator,
                mask,
                immediate,
                immediate_mask,
            )
        }
    }

    pub fn exception_model(&self, discriminator: u64) -> Option<ExceptionModel> {
        self.exception_model_with_immediate(discriminator, 0)
    }

    pub fn exception_model_with_immediate(
        &self,
        discriminator: u64,
        immediate: u64,
    ) -> Option<ExceptionModel> {
        let mut model = std::mem::MaybeUninit::uninit();
        unsafe {
            BNGetPlatformExceptionModel(self.handle, discriminator, immediate, model.as_mut_ptr())
                .then(|| model.assume_init())
        }
    }

    pub fn exception_models(&self) -> Vec<ExceptionModelRule> {
        unsafe {
            let mut count = 0;
            let list = BNGetPlatformExceptionModels(self.handle, &mut count);
            let result = if count == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(list, count).to_vec()
            };
            BNFreeExceptionModelRuleList(list);
            result
        }
    }
}

/// Presentation metadata only; it never changes an exception's analysis model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionDisplay {
    pub name: String,
    pub value_mask: Option<u64>,
    pub value_shift: u8,
    pub show_immediate: bool,
    pub value_from_immediate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionDisplayRule {
    pub discriminator: u64,
    pub mask: u64,
    pub display: ExceptionDisplay,
    pub immediate: u64,
    pub immediate_mask: u64,
}

impl ExceptionDisplay {
    unsafe fn from_raw(raw: &BNExceptionDisplay) -> Self {
        Self {
            name: ffi::CStr::from_ptr(raw.name).to_string_lossy().into_owned(),
            value_mask: raw.hasValue.then_some(raw.valueMask),
            value_shift: raw.valueShift,
            show_immediate: raw.showImmediate,
            value_from_immediate: raw.valueFromImmediate,
        }
    }
}

impl Platform {
    pub fn set_exception_display(&self, rule: &ExceptionDisplayRule) -> bool {
        let Ok(name) = ffi::CString::new(rule.display.name.as_str()) else {
            return false;
        };
        let raw = BNExceptionDisplayRule {
            immediate: rule.immediate,
            immediateMask: rule.immediate_mask,
            discriminator: rule.discriminator,
            mask: rule.mask,
            display: BNExceptionDisplay {
                name: name.as_ptr() as *mut _,
                hasValue: rule.display.value_mask.is_some(),
                valueMask: rule.display.value_mask.unwrap_or(0),
                valueShift: rule.display.value_shift,
                showImmediate: rule.display.show_immediate,
                valueFromImmediate: rule.display.value_from_immediate,
            },
        };
        unsafe { BNSetPlatformExceptionDisplay(self.handle, &raw) }
    }

    pub fn remove_exception_display(&self, discriminator: u64, mask: u64) -> bool {
        self.remove_exception_display_with_immediate_rule(discriminator, mask, 0, 0)
    }

    pub fn remove_exception_display_with_immediate_rule(
        &self,
        discriminator: u64,
        mask: u64,
        immediate: u64,
        immediate_mask: u64,
    ) -> bool {
        unsafe {
            BNRemovePlatformExceptionDisplay(
                self.handle,
                discriminator,
                mask,
                immediate,
                immediate_mask,
            )
        }
    }

    pub fn exception_display(&self, discriminator: u64) -> Option<ExceptionDisplay> {
        self.exception_display_with_immediate(discriminator, 0)
    }

    pub fn exception_display_with_immediate(
        &self,
        discriminator: u64,
        immediate: u64,
    ) -> Option<ExceptionDisplay> {
        unsafe {
            let raw = BNGetPlatformExceptionDisplay(self.handle, discriminator, immediate);
            if raw.is_null() {
                return None;
            }
            let result = ExceptionDisplay::from_raw(&*raw);
            BNFreeExceptionDisplay(raw);
            Some(result)
        }
    }

    pub fn exception_displays(&self) -> Vec<ExceptionDisplayRule> {
        unsafe {
            let mut count = 0;
            let raw = BNGetPlatformExceptionDisplays(self.handle, &mut count);
            let result = (0..count)
                .map(|i| {
                    let rule = &*raw.add(i);
                    ExceptionDisplayRule {
                        discriminator: rule.discriminator,
                        mask: rule.mask,
                        immediate: rule.immediate,
                        immediate_mask: rule.immediateMask,
                        display: ExceptionDisplay::from_raw(&rule.display),
                    }
                })
                .collect();
            BNFreeExceptionDisplayRuleList(raw, count);
            result
        }
    }
}
