// Copyright (c) 2015-2026 Vector 35 Inc
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to
// deal in the Software without restriction, including without limitation the
// rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
// sell copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
// IN THE SOFTWARE.

#include "binaryninjaapi.h"

using namespace std;
using namespace BinaryNinja;


Platform::Platform(BNPlatform* platform)
{
	m_object = platform;
}


CorePlatform::CorePlatform(BNPlatform* platform) : Platform(platform) {}


Platform::Platform(Architecture* arch, const string& name)
{
	BNCustomPlatform plat;
	plat.context = this;
	plat.init = InitCallback;
	plat.viewInit = InitViewCallback;
	plat.getGlobalRegisters = GetGlobalRegistersCallback;
	plat.freeRegisterList = FreeRegisterListCallback;
	plat.getAddressSize = GetAddressSizeCallback;
	plat.getGlobalRegisterType = GetGlobalRegisterTypeCallback;
	plat.adjustTypeParserInput = AdjustTypeParserInputCallback;
	plat.freeTypeParserInput = FreeTypeParserInputCallback;
	plat.getFallbackEnabled = GetFallbackEnabledCallback;
	m_object = BNCreateCustomPlatform(arch->GetObject(), name.c_str(), &plat);
	AddRefForRegistration();
}


Platform::Platform(Architecture* arch, const string& name, const string& typeFile, const vector<string>& includeDirs)
{
	BNCustomPlatform plat;
	plat.context = this;
	plat.init = InitCallback;
	plat.viewInit = InitViewCallback;
	plat.getGlobalRegisters = GetGlobalRegistersCallback;
	plat.freeRegisterList = FreeRegisterListCallback;
	plat.getGlobalRegisterType = GetGlobalRegisterTypeCallback;
	plat.getAddressSize = GetAddressSizeCallback;
	plat.adjustTypeParserInput = AdjustTypeParserInputCallback;
	plat.freeTypeParserInput = FreeTypeParserInputCallback;
	plat.getFallbackEnabled = GetFallbackEnabledCallback;
	const char** includeDirList = new const char*[includeDirs.size()];
	for (size_t i = 0; i < includeDirs.size(); i++)
		includeDirList[i] = includeDirs[i].c_str();
	m_object = BNCreateCustomPlatformWithTypes(
	    arch->GetObject(), name.c_str(), &plat,
			typeFile.c_str(), includeDirList, includeDirs.size());
	delete[] includeDirList;
	AddRefForRegistration();
}




void Platform::InitCallback(void* ctxt, BNPlatform* plat)
{
}


void Platform::InitViewCallback(void* ctxt, BNBinaryView* view)
{
	CallbackRef<Platform> plat(ctxt);
	Ref<BinaryView> viewObj = new BinaryView(BNNewViewReference(view));
	plat->BinaryViewInit(viewObj);
}


uint32_t* Platform::GetGlobalRegistersCallback(void* ctxt, size_t* count)
{
	CallbackRef<Platform> plat(ctxt);

	std::vector<uint32_t> regs = plat->GetGlobalRegisters();
	*count = regs.size();

	uint32_t* result = new uint32_t[regs.size()];
	for (size_t i = 0; i < regs.size(); i++)
		result[i] = regs[i];

	return result;
}


void Platform::AdjustTypeParserInputCallback(
	void* ctxt,
	BNTypeParser* parser,
	const char* const* argumentsIn,
	size_t argumentsLenIn,
	const char* const* sourceFileNamesIn,
	const char* const* sourceFileValuesIn,
	size_t sourceFilesLenIn,
	char*** argumentsOut,
	size_t* argumentsLenOut,
	char*** sourceFileNamesOut,
	char*** sourceFileValuesOut,
	size_t* sourceFilesLenOut
)
{
	CallbackRef<Platform> plat(ctxt);
	Ref<TypeParser> parserCpp = new CoreTypeParser(parser);

	vector<string> arguments;
	arguments.reserve(argumentsLenIn);
	for (size_t i = 0; i < argumentsLenIn; i ++)
	{
		arguments.push_back(argumentsIn[i]);
	}

	vector<pair<string, string>> sourceFiles;
	sourceFiles.reserve(sourceFilesLenIn);
	for (size_t i = 0; i < sourceFilesLenIn; i ++)
	{
		sourceFiles.push_back(make_pair(sourceFileNamesIn[i], sourceFileValuesIn[i]));
	}

	plat->AdjustTypeParserInput(
		parserCpp,
		arguments,
		sourceFiles
	);

	vector<const char*> argumentsPtrs;
	argumentsPtrs.reserve(arguments.size());
	for (auto& argument : arguments)
	{
		argumentsPtrs.push_back(argument.c_str());
	}
	*argumentsOut = BNAllocStringList(argumentsPtrs.data(), argumentsPtrs.size());
	*argumentsLenOut = arguments.size();

	vector<const char*> sourceFileNamesPtrs;
	vector<const char*> sourceFileValuesPtrs;
	for (auto& [sourceFileName, sourceFileValue] : sourceFiles)
	{
		sourceFileNamesPtrs.push_back(sourceFileName.c_str());
		sourceFileValuesPtrs.push_back(sourceFileValue.c_str());
	}
	*sourceFileNamesOut = BNAllocStringList(sourceFileNamesPtrs.data(), sourceFileNamesPtrs.size());
	*sourceFileValuesOut = BNAllocStringList(sourceFileValuesPtrs.data(), sourceFileValuesPtrs.size());
	*sourceFilesLenOut = sourceFiles.size();
}


void Platform::FreeTypeParserInputCallback(
	void* ctxt,
	char** arguments,
	size_t argumentsLen,
	char** sourceFileNames,
	char** sourceFileValues,
	size_t sourceFilesLen
)
{
	(void)ctxt;
	BNFreeStringList(arguments, argumentsLen);
	BNFreeStringList(sourceFileNames, sourceFilesLen);
	BNFreeStringList(sourceFileValues, sourceFilesLen);
}


void Platform::FreeRegisterListCallback(void*, uint32_t* regs, size_t)
{
	delete[] regs;
}


BNType* Platform::GetGlobalRegisterTypeCallback(void* ctxt, uint32_t reg)
{
	CallbackRef<Platform> plat(ctxt);

	Ref<Type> result = plat->GetGlobalRegisterType(reg);

	if (!result)
		return nullptr;

	return BNNewTypeReference(result->GetObject());
}


size_t Platform::GetAddressSizeCallback(void* ctxt)
{
	CallbackRef<Platform> plat(ctxt);
	return plat->GetAddressSize();
}


bool Platform::GetFallbackEnabledCallback(void* ctxt)
{
	CallbackRef<Platform> plat(ctxt);
	return plat->GetFallbackEnabled();
}


Ref<Architecture> Platform::GetArchitecture() const
{
	return new CoreArchitecture(BNGetPlatformArchitecture(m_object));
}


string Platform::GetName() const
{
	char* str = BNGetPlatformName(m_object);
	string result = str;
	BNFreeString(str);
	return result;
}


void Platform::Register(const string& os, Platform* platform)
{
	BNRegisterPlatform(os.c_str(), platform->GetObject());
}


Ref<Platform> Platform::GetByName(const string& name)
{
	BNPlatform* platform = BNGetPlatformByName(name.c_str());
	if (!platform)
		return nullptr;
	return new CorePlatform(platform);
}


vector<Ref<Platform>> Platform::GetList()
{
	size_t count;
	BNPlatform** list = BNGetPlatformList(&count);

	vector<Ref<Platform>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CorePlatform(BNNewPlatformReference(list[i])));

	BNFreePlatformList(list, count);
	return result;
}


vector<Ref<Platform>> Platform::GetList(Architecture* arch)
{
	size_t count;
	BNPlatform** list = BNGetPlatformListByArchitecture(arch->GetObject(), &count);

	vector<Ref<Platform>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CorePlatform(BNNewPlatformReference(list[i])));

	BNFreePlatformList(list, count);
	return result;
}


vector<Ref<Platform>> Platform::GetList(const string& os)
{
	size_t count;
	BNPlatform** list = BNGetPlatformListByOS(os.c_str(), &count);

	vector<Ref<Platform>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CorePlatform(BNNewPlatformReference(list[i])));

	BNFreePlatformList(list, count);
	return result;
}


vector<Ref<Platform>> Platform::GetList(const string& os, Architecture* arch)
{
	size_t count;
	BNPlatform** list = BNGetPlatformListByOSAndArchitecture(os.c_str(), arch->GetObject(), &count);

	vector<Ref<Platform>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CorePlatform(BNNewPlatformReference(list[i])));

	BNFreePlatformList(list, count);
	return result;
}


vector<std::string> Platform::GetOSList()
{
	size_t count;
	char** list = BNGetPlatformOSList(&count);

	vector<string> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(list[i]);

	BNFreePlatformOSList(list, count);
	return result;
}


Ref<CallingConvention> Platform::GetDefaultCallingConvention() const
{
	BNCallingConvention* cc = BNGetPlatformDefaultCallingConvention(m_object);
	if (!cc)
		return nullptr;
	return new CoreCallingConvention(cc);
}


Ref<CallingConvention> Platform::GetCdeclCallingConvention() const
{
	BNCallingConvention* cc = BNGetPlatformCdeclCallingConvention(m_object);
	if (!cc)
		return nullptr;
	return new CoreCallingConvention(cc);
}


Ref<CallingConvention> Platform::GetStdcallCallingConvention() const
{
	BNCallingConvention* cc = BNGetPlatformStdcallCallingConvention(m_object);
	if (!cc)
		return nullptr;
	return new CoreCallingConvention(cc);
}


Ref<CallingConvention> Platform::GetFastcallCallingConvention() const
{
	BNCallingConvention* cc = BNGetPlatformFastcallCallingConvention(m_object);
	if (!cc)
		return nullptr;
	return new CoreCallingConvention(cc);
}


vector<Ref<CallingConvention>> Platform::GetCallingConventions() const
{
	size_t count;
	BNCallingConvention** list = BNGetPlatformCallingConventions(m_object, &count);

	vector<Ref<CallingConvention>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CoreCallingConvention(BNNewCallingConventionReference(list[i])));

	BNFreeCallingConventionList(list, count);
	return result;
}


Ref<CallingConvention> Platform::GetSystemCallConvention() const
{
	return GetSystemCallConventionInNamespace(0);
}


vector<SystemCallNamespaceInfo> Platform::GetSystemCallNamespaces() const
{
	size_t count;
	auto namespaces = BNGetPlatformSystemCallNamespaces(m_object, &count);
	vector<SystemCallNamespaceInfo> result;
	for (size_t i = 0; i < count; i++)
	{
		Ref<CallingConvention> cc;
		if (namespaces[i].callingConvention)
			cc = new CoreCallingConvention(BNNewCallingConventionReference(namespaces[i].callingConvention));
		result.push_back({namespaces[i].id, namespaces[i].name, cc});
	}
	BNFreeSystemCallNamespaceList(namespaces, count);
	return result;
}


bool Platform::RegisterSystemCallNamespace(uint32_t id, const string& name, CallingConvention* cc)
{
	return BNRegisterPlatformSystemCallNamespace(m_object, id, name.c_str(), cc ? cc->GetObject() : nullptr);
}


Ref<CallingConvention> Platform::GetSystemCallConventionInNamespace(uint32_t id) const
{
	BNCallingConvention* cc = BNGetPlatformSystemCallConventionInNamespace(m_object, id);
	if (!cc)
		return nullptr;
	return new CoreCallingConvention(cc);
}


bool Platform::SetSystemCallConventionInNamespace(uint32_t id, CallingConvention* cc)
{
	return BNSetPlatformSystemCallConventionInNamespace(m_object, id, cc ? cc->GetObject() : nullptr);
}


void Platform::RegisterCallingConvention(CallingConvention* cc)
{
	BNRegisterPlatformCallingConvention(m_object, cc->GetObject());
}


void Platform::RegisterDefaultCallingConvention(CallingConvention* cc)
{
	BNRegisterPlatformDefaultCallingConvention(m_object, cc->GetObject());
}


void Platform::RegisterCdeclCallingConvention(CallingConvention* cc)
{
	BNRegisterPlatformCdeclCallingConvention(m_object, cc->GetObject());
}


void Platform::RegisterStdcallCallingConvention(CallingConvention* cc)
{
	BNRegisterPlatformStdcallCallingConvention(m_object, cc->GetObject());
}


void Platform::RegisterFastcallCallingConvention(CallingConvention* cc)
{
	BNRegisterPlatformFastcallCallingConvention(m_object, cc->GetObject());
}


void Platform::SetSystemCallConvention(CallingConvention* cc)
{
	SetSystemCallConventionInNamespace(0, cc);
}


void Platform::BinaryViewInit(BinaryView*)
{
}


std::vector<uint32_t> Platform::GetGlobalRegisters()
{
	return GetArchitecture()->GetGlobalRegisters();
}


Ref<Type> Platform::GetGlobalRegisterType(uint32_t reg)
{
	return nullptr;
}


bool Platform::GetFallbackEnabled()
{
	return true;
}


size_t Platform::GetAddressSize() const
{
	return GetArchitecture()->GetAddressSize();
}


std::vector<uint32_t> CorePlatform::GetGlobalRegisters()
{
	size_t count;
	uint32_t* regs = BNGetPlatformGlobalRegisters(m_object, &count);

	std::vector<uint32_t> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(regs[i]);

	BNFreeRegisterList(regs);

	return result;
}


Ref<Type> CorePlatform::GetGlobalRegisterType(uint32_t reg)
{
	BNType* res = BNGetPlatformGlobalRegisterType(m_object, reg);
	if (!res)
		return nullptr;
	return new Type(res);
}


size_t CorePlatform::GetAddressSize() const
{
	return BNGetPlatformAddressSize(m_object);
}


void Platform::AdjustTypeParserInput(
	Ref<TypeParser> parser,
	vector<string>& arguments,
	vector<pair<string, string>>& sourceFiles
)
{
	(void)parser;
	(void)arguments;
	(void)sourceFiles;
}


void CorePlatform::AdjustTypeParserInput(
	Ref<TypeParser> parser,
	vector<string>& arguments,
	vector<pair<string, string>>& sourceFiles
)
{
	vector<const char*> argumentsIn;
	argumentsIn.reserve(arguments.size());
	for (size_t i = 0; i < arguments.size(); i ++)
	{
		argumentsIn.push_back(arguments[i].c_str());
	}
	vector<const char*> sourceFileNamesIn;
	vector<const char*> sourceFileValuesIn;
	for (size_t i = 0; i < sourceFiles.size(); i ++)
	{
		sourceFileNamesIn.push_back(sourceFiles[i].first.c_str());
		sourceFileValuesIn.push_back(sourceFiles[i].second.c_str());
	}

	char** argumentsOut;
	size_t argumentsLenOut;
	char** sourceFileNamesOut;
	char** sourceFileValuesOut;
	size_t sourceFilesLenOut;

	BNPlatformAdjustTypeParserInput(
		m_object,
		parser->m_object,
		argumentsIn.data(),
		argumentsIn.size(),
		sourceFileNamesIn.data(),
		sourceFileValuesIn.data(),
		sourceFileNamesIn.size(),
		&argumentsOut,
		&argumentsLenOut,
		&sourceFileNamesOut,
		&sourceFileValuesOut,
		&sourceFilesLenOut
	);

	arguments.clear();
	for (size_t i = 0; i < argumentsLenOut; i ++)
	{
		arguments.push_back(argumentsOut[i]);
	}
	sourceFiles.clear();
	for (size_t i = 0; i < sourceFilesLenOut; i ++)
	{
		sourceFiles.push_back(make_pair(sourceFileNamesOut[i], sourceFileValuesOut[i]));
	}

	BNFreeStringList(argumentsOut, argumentsLenOut);
	BNFreeStringList(sourceFileNamesOut, sourceFilesLenOut);
	BNFreeStringList(sourceFileValuesOut, sourceFilesLenOut);
}


Ref<Platform> Platform::GetRelatedPlatform(Architecture* arch)
{
	BNPlatform* platform = BNGetRelatedPlatform(m_object, arch->GetObject());
	if (!platform)
		return nullptr;
	return new CorePlatform(platform);
}


void Platform::AddRelatedPlatform(Architecture* arch, Platform* platform)
{
	BNAddRelatedPlatform(m_object, arch->GetObject(), platform->GetObject());
}


std::vector<Ref<Platform>> Platform::GetRelatedPlatforms()
{
	size_t count;
	BNPlatform** related = BNGetRelatedPlatforms(m_object, &count);

	std::vector<Ref<Platform>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
	{
		result.push_back(new CorePlatform(BNNewPlatformReference(related[i])));
	}

	BNFreePlatformList(related, count);
	return result;
}


Ref<Platform> Platform::GetAssociatedPlatformByAddress(uint64_t& addr)
{
	BNPlatform* platform = BNGetAssociatedPlatformByAddress(m_object, &addr);
	if (!platform)
		return nullptr;
	return new CorePlatform(platform);
}


map<QualifiedName, Ref<Type>> Platform::GetTypes()
{
	size_t count;
	BNQualifiedNameAndType* types = BNGetPlatformTypes(m_object, &count);

	map<QualifiedName, Ref<Type>> result;
	for (size_t i = 0; i < count; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&types[i].name);
		result[name] = new Type(BNNewTypeReference(types[i].type));
	}

	BNFreeTypeAndNameList(types, count);
	return result;
}


map<QualifiedName, Ref<Type>> Platform::GetVariables()
{
	size_t count;
	BNQualifiedNameAndType* types = BNGetPlatformVariables(m_object, &count);

	map<QualifiedName, Ref<Type>> result;
	for (size_t i = 0; i < count; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&types[i].name);
		result[name] = new Type(BNNewTypeReference(types[i].type));
	}

	BNFreeTypeAndNameList(types, count);
	return result;
}


map<QualifiedName, Ref<Type>> Platform::GetFunctions()
{
	size_t count;
	BNQualifiedNameAndType* types = BNGetPlatformFunctions(m_object, &count);

	map<QualifiedName, Ref<Type>> result;
	for (size_t i = 0; i < count; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&types[i].name);
		result[name] = new Type(BNNewTypeReference(types[i].type));
	}

	BNFreeTypeAndNameList(types, count);
	return result;
}


map<uint32_t, QualifiedNameAndType> Platform::GetSystemCalls()
{
	return GetSystemCallsInNamespace(0);
}


map<uint32_t, QualifiedNameAndType> Platform::GetSystemCallsInNamespace(uint32_t id)
{
	size_t count;
	BNSystemCallInfo* calls = BNGetPlatformSystemCallsInNamespace(m_object, id, &count);

	map<uint32_t, QualifiedNameAndType> result;
	for (size_t i = 0; i < count; i++)
	{
		QualifiedNameAndType nt;
		nt.name = QualifiedName::FromAPIStruct(&calls[i].name);
		nt.type = new Type(BNNewTypeReference(calls[i].type));
		result[calls[i].number] = nt;
	}

	BNFreeSystemCallList(calls, count);
	return result;
}


bool Platform::DefineSystemCallInNamespace(uint32_t id, uint32_t number, const QualifiedName& name, Type* type)
{
	BNQualifiedName apiName = name.ToAPIStruct();
	bool result = BNDefinePlatformSystemCallInNamespace(
		m_object, id, number, &apiName, type ? type->GetObject() : nullptr);
	QualifiedName::FreeAPIStruct(&apiName);
	return result;
}


vector<Ref<TypeLibrary>> Platform::GetTypeLibraries()
{
	size_t count;
	BNTypeLibrary** libs = BNGetPlatformTypeLibraries(m_object, &count);

	vector<Ref<TypeLibrary>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; ++i)
	{
		result.push_back(new TypeLibrary(BNNewTypeLibraryReference(libs[i])));
	}

	BNFreeTypeLibraryList(libs, count);
	return result;
}


vector<Ref<TypeLibrary>> Platform::GetTypeLibrariesByName(const std::string& name)
{
	size_t count;
	BNTypeLibrary** libs = BNGetPlatformTypeLibrariesByName(m_object, name.c_str(), &count);

	vector<Ref<TypeLibrary>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; ++i)
	{
		result.push_back(new TypeLibrary(BNNewTypeLibraryReference(libs[i])));
	}

	BNFreeTypeLibraryList(libs, count);
	return result;
}


TypeContainer Platform::GetTypeContainer()
{
	return TypeContainer(BNGetPlatformTypeContainer(m_object));
}


Ref<Type> Platform::GetTypeByName(const QualifiedName& name)
{
	BNQualifiedName nameObj = name.ToAPIStruct();
	BNType* type = BNGetPlatformTypeByName(m_object, &nameObj);
	QualifiedName::FreeAPIStruct(&nameObj);
	if (!type)
		return nullptr;
	return new Type(type);
}


Ref<Type> Platform::GetVariableByName(const QualifiedName& name)
{
	BNQualifiedName nameObj = name.ToAPIStruct();
	BNType* type = BNGetPlatformVariableByName(m_object, &nameObj);
	QualifiedName::FreeAPIStruct(&nameObj);
	if (!type)
		return nullptr;
	return new Type(type);
}


Ref<Type> Platform::GetFunctionByName(const QualifiedName& name, bool exactMatch)
{
	BNQualifiedName nameObj = name.ToAPIStruct();
	BNType* type = BNGetPlatformFunctionByName(m_object, &nameObj, exactMatch);
	QualifiedName::FreeAPIStruct(&nameObj);
	if (!type)
		return nullptr;
	return new Type(type);
}


string Platform::GetSystemCallName(uint32_t n)
{
	return GetSystemCallNameInNamespace(0, n);
}


string Platform::GetSystemCallNameInNamespace(uint32_t id, uint32_t n)
{
	char* str = BNGetPlatformSystemCallNameInNamespace(m_object, id, n);
	string result = str;
	BNFreeString(str);
	return result;
}


Ref<Type> Platform::GetSystemCallType(uint32_t n)
{
	return GetSystemCallTypeInNamespace(0, n);
}


Ref<Type> Platform::GetSystemCallTypeInNamespace(uint32_t id, uint32_t n)
{
	BNType* type = BNGetPlatformSystemCallTypeInNamespace(m_object, id, n);
	if (!type)
		return nullptr;
	return new Type(type);
}


string Platform::GenerateAutoPlatformTypeId(const QualifiedName& name)
{
	BNQualifiedName nameObj = name.ToAPIStruct();
	char* str = BNGenerateAutoPlatformTypeId(m_object, &nameObj);
	string result = str;
	QualifiedName::FreeAPIStruct(&nameObj);
	BNFreeString(str);
	return result;
}


Ref<NamedTypeReference> Platform::GenerateAutoPlatformTypeReference(
    BNNamedTypeReferenceClass cls, const QualifiedName& name)
{
	string id = GenerateAutoPlatformTypeId(name);
	return new NamedTypeReference(cls, id, name);
}


string Platform::GetAutoPlatformTypeIdSource()
{
	char* str = BNGetAutoPlatformTypeIdSource(m_object);
	string result = str;
	BNFreeString(str);
	return result;
}


bool Platform::ParseTypesFromSource(const string& source, const string& fileName, map<QualifiedName, Ref<Type>>& types,
    map<QualifiedName, Ref<Type>>& variables, map<QualifiedName, Ref<Type>>& functions, string& errors,
    const vector<string>& includeDirs, const string& autoTypeSource)
{
	BNTypeParserResult result;
	char* errorStr;
	const char** includeDirList = new const char*[includeDirs.size()];

	for (size_t i = 0; i < includeDirs.size(); i++)
		includeDirList[i] = includeDirs[i].c_str();

	types.clear();
	variables.clear();
	functions.clear();

	bool ok = BNParseTypesFromSource(m_object, source.c_str(), fileName.c_str(), &result, &errorStr, includeDirList,
	    includeDirs.size(), autoTypeSource.c_str());
	errors = errorStr;
	BNFreeString(errorStr);
	delete[] includeDirList;
	if (!ok)
	{
		BNFreeTypeParserResult(&result);
		return false;
	}

	for (size_t i = 0; i < result.typeCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.types[i].name);
		types[name] = new Type(BNNewTypeReference(result.types[i].type));
	}
	for (size_t i = 0; i < result.variableCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.variables[i].name);
		variables[name] = new Type(BNNewTypeReference(result.variables[i].type));
	}
	for (size_t i = 0; i < result.functionCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.functions[i].name);
		functions[name] = new Type(BNNewTypeReference(result.functions[i].type));
	}
	BNFreeTypeParserResult(&result);
	return true;
}


bool Platform::ParseTypesFromSourceFile(const string& fileName, map<QualifiedName, Ref<Type>>& types,
    map<QualifiedName, Ref<Type>>& variables, map<QualifiedName, Ref<Type>>& functions, string& errors,
    const vector<string>& includeDirs, const string& autoTypeSource)
{
	BNTypeParserResult result;
	char* errorStr;
	const char** includeDirList = new const char*[includeDirs.size()];

	for (size_t i = 0; i < includeDirs.size(); i++)
		includeDirList[i] = includeDirs[i].c_str();

	types.clear();
	variables.clear();
	functions.clear();

	bool ok = BNParseTypesFromSourceFile(
	    m_object, fileName.c_str(), &result, &errorStr, includeDirList, includeDirs.size(), autoTypeSource.c_str());
	errors = errorStr;
	BNFreeString(errorStr);
	delete[] includeDirList;
	if (!ok)
	{
		BNFreeTypeParserResult(&result);
		return false;
	}

	for (size_t i = 0; i < result.typeCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.types[i].name);
		types[name] = new Type(BNNewTypeReference(result.types[i].type));
	}
	for (size_t i = 0; i < result.variableCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.variables[i].name);
		variables[name] = new Type(BNNewTypeReference(result.variables[i].type));
	}
	for (size_t i = 0; i < result.functionCount; i++)
	{
		QualifiedName name = QualifiedName::FromAPIStruct(&result.functions[i].name);
		functions[name] = new Type(BNNewTypeReference(result.functions[i].type));
	}
	BNFreeTypeParserResult(&result);
	return true;
}


bool Platform::SetExceptionModel(const BNExceptionModelRule& rule)
{
	return BNSetPlatformExceptionModel(m_object, &rule);
}


bool Platform::RemoveExceptionModel(uint64_t discriminator, uint64_t mask, uint64_t immediate, uint64_t immediateMask)
{
	return BNRemovePlatformExceptionModel(m_object, discriminator, mask, immediate, immediateMask);
}


std::vector<BNExceptionModelRule> Platform::GetExceptionModels() const
{
	size_t count;
	auto rules = BNGetPlatformExceptionModels(m_object, &count);
	std::vector<BNExceptionModelRule> result(rules, rules + count);
	BNFreeExceptionModelRuleList(rules);
	return result;
}


std::optional<BNExceptionModel> Platform::GetExceptionModel(uint64_t discriminator, uint64_t immediate) const
{
	BNExceptionModel result;
	if (!BNGetPlatformExceptionModel(m_object, discriminator, immediate, &result))
		return std::nullopt;
	return result;
}


bool Platform::SetExceptionDisplay(const ExceptionDisplayRule& rule)
{
	if (rule.display.name.find('\0') != string::npos)
		return false;
	BNExceptionDisplayRule raw {rule.discriminator, rule.mask,
		{const_cast<char*>(rule.display.name.c_str()), rule.display.valueMask.has_value(),
		 rule.display.valueMask.value_or(0), rule.display.valueShift, rule.display.showImmediate, rule.display.valueFromImmediate},
		rule.immediate, rule.immediateMask};
	return BNSetPlatformExceptionDisplay(m_object, &raw);
}


bool Platform::RemoveExceptionDisplay(uint64_t discriminator, uint64_t mask, uint64_t immediate, uint64_t immediateMask)
{
	return BNRemovePlatformExceptionDisplay(m_object, discriminator, mask, immediate, immediateMask);
}


static ExceptionDisplay FromAPIExceptionDisplay(const BNExceptionDisplay& display)
{
	return {display.name, display.hasValue ? std::optional<uint64_t>(display.valueMask) : std::nullopt,
		display.valueShift, display.showImmediate, display.valueFromImmediate};
}


std::optional<ExceptionDisplay> Platform::GetExceptionDisplay(uint64_t discriminator, uint64_t immediate) const
{
	auto display = BNGetPlatformExceptionDisplay(m_object, discriminator, immediate);
	if (!display)
		return std::nullopt;
	auto result = FromAPIExceptionDisplay(*display);
	BNFreeExceptionDisplay(display);
	return result;
}


std::vector<ExceptionDisplayRule> Platform::GetExceptionDisplays() const
{
	size_t count;
	auto rules = BNGetPlatformExceptionDisplays(m_object, &count);
	std::vector<ExceptionDisplayRule> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back({rules[i].discriminator, rules[i].mask, FromAPIExceptionDisplay(rules[i].display),
			rules[i].immediate, rules[i].immediateMask});
	BNFreeExceptionDisplayRuleList(rules, count);
	return result;
}
