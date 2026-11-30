#include "binaryninjaapi.h"
#include "ffi.h"
#include <filesystem>

using namespace BinaryNinja;
using namespace std;
namespace fs = std::filesystem;


BNParsedType ParsedType::ToAPIStruct() const
{
	BNParsedType result;
	result.name = name.ToAPIStruct();
	result.type = BNNewTypeReference(type->GetObject());
	result.isUser = isUser;
	return result;
}


ParsedType ParsedType::FromAPIStruct(const BNParsedType* object)
{
	ParsedType result;
	result.name = QualifiedName::FromAPIStruct(&object->name);
	result.type = new Type(BNNewTypeReference(object->type));
	result.isUser = object->isUser;
	return result;
}


void ParsedType::FreeAPIStruct(BNParsedType* object)
{
	QualifiedName::FreeAPIStruct(&object->name);
	BNFreeType(object->type);
}


BNTypeParserResult TypeParserResult::ToAPIStruct() const
{
	BNTypeParserResult result;
	result.types = AllocAPIStructList<ParsedType>(types, &result.typeCount);
	result.variables = AllocAPIStructList<ParsedType>(variables, &result.variableCount);
	result.functions = AllocAPIStructList<ParsedType>(functions, &result.functionCount);
	return result;
}


TypeParserResult TypeParserResult::FromAPIStruct(const BNTypeParserResult* object)
{
	TypeParserResult result;
	result.types = ParseAPIStructList<ParsedType>(object->types, object->typeCount);
	result.variables = ParseAPIStructList<ParsedType>(object->variables, object->variableCount);
	result.functions = ParseAPIStructList<ParsedType>(object->functions, object->functionCount);
	return result;
}


void TypeParserResult::FreeAPIStruct(BNTypeParserResult* object)
{
	FreeAPIStructList<ParsedType>(object->types, object->typeCount);
	FreeAPIStructList<ParsedType>(object->variables, object->variableCount);
	FreeAPIStructList<ParsedType>(object->functions, object->functionCount);
}


BNTypeParserError TypeParserError::ToAPIStruct() const
{
	BNTypeParserError result;
	result.severity = severity;
	result.message = BNAllocString(message.c_str());
	result.fileName = BNAllocString(fileName.c_str());
	result.line = line;
	result.column = column;
	return result;
}


TypeParserError TypeParserError::FromAPIStruct(const BNTypeParserError* object)
{
	TypeParserError result;
	result.severity = object->severity;
	result.message = object->message;
	result.fileName = object->fileName;
	result.line = object->line;
	result.column = object->column;
	return result;
}


void TypeParserError::FreeAPIStruct(BNTypeParserError* object)
{
	BNFreeString(object->message);
	BNFreeString(object->fileName);
}


TypeParserSettings::TypeParserSettings(Ref<Platform> platform): platform(platform)
{
	if (!platform)
	{
		this->platform = new CorePlatform(BNGetArchitectureStandalonePlatform(BNGetNativeTypeParserArchitecture()));
	}
}


TypeParserSettings TypeParserSettings::FromAPIStruct(const BNTypeParserSettings* settings)
{
	if (!settings)
	{
		return TypeParserSettings();
	}

	TypeParserSettings result(settings->platform ? new CorePlatform(BNNewPlatformReference(settings->platform)) : nullptr);
	result.fileName = settings->fileName ? settings->fileName : "input.hpp";
	if (settings->existingTypes)
	{
		result.existingTypes.emplace(BNDuplicateTypeContainer(settings->existingTypes));
	}
	result.options = ParseStringList(settings->options, settings->optionCount);
	result.includeDirs = ParseStringList(settings->includeDirs, settings->includeDirCount);
	result.autoTypeSource = settings->autoTypeSource ? settings->autoTypeSource : "";
	result.importDependencies = settings->importDependencies;
	return result;
}


BNTypeParserSettings TypeParserSettings::ToAPIStruct() const
{
	BNTypeParserSettings result;
	result.platform = platform ? platform->GetObject() : nullptr;
	result.fileName = AllocApiString(fileName);
	result.existingTypes = existingTypes.has_value() ? existingTypes->GetObject() : nullptr;
	result.options = AllocApiStringList(options, &result.optionCount);
	result.includeDirs = AllocApiStringList(includeDirs, &result.includeDirCount);
	result.autoTypeSource = AllocApiString(autoTypeSource);
	result.importDependencies = importDependencies;
	return result;
}


void TypeParserSettings::FreeAPIStruct(BNTypeParserSettings* settings)
{
	FreeApiString(settings->fileName);
	FreeApiStringList(settings->options, settings->optionCount);
	FreeApiStringList(settings->includeDirs, settings->includeDirCount);
	FreeApiString(settings->autoTypeSource);
}


static std::optional<TypeContainer> ExistingTypesFromAPI(BNTypeContainer* existingTypes)
{
	if (!existingTypes)
		return std::nullopt;

	return TypeContainer {BNDuplicateTypeContainer(existingTypes)};
}


TypeParser::TypeParser(const string& name) : m_nameForRegister(name) {}


TypeParser::TypeParser(BNTypeParser* parser)
{
	m_object = parser;
}


vector<Ref<TypeParser>> TypeParser::GetList()
{
	size_t count;
	BNTypeParser** list = BNGetTypeParserList(&count);
	vector<Ref<TypeParser>> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
		result.push_back(new CoreTypeParser(list[i]));
	BNFreeTypeParserList(list);
	return result;
}


Ref<TypeParser> TypeParser::GetByName(const string& name)
{
	BNTypeParser* result = BNGetTypeParserByName(name.c_str());
	if (!result)
		return nullptr;
	return new CoreTypeParser(result);
}


Ref<TypeParser> TypeParser::GetDefault()
{
	return new CoreTypeParser(BNGetDefaultTypeParser());
}


void TypeParser::Register(TypeParser* parser)
{
	BNTypeParserCallbacks cb {};
	cb.context = parser;
	cb.getOptionText = GetOptionTextCallback;
	cb.preprocessSource = PreprocessSourceCallback;
	cb.parseTypesFromSource = ParseTypesFromSourceCallback;
	cb.parseTypeString = ParseTypeStringCallback;
	cb.freeString = FreeStringCallback;
	cb.freeResult = FreeResultCallback;
	cb.freeQualifiedNameAndType = FreeQualifiedNameAndTypeCallback;
	cb.freeErrorList = FreeErrorListCallback;
	parser->m_object = BNRegisterTypeParser(parser->m_nameForRegister.c_str(), &cb);
}


std::vector<std::string> TypeParser::ParseOptionsText(const std::string& optionsText)
{
	size_t count;
	char** options = BNParseTypeParserOptionsText(optionsText.c_str(), &count);

	std::vector<std::string> result;
	result.reserve(count);
	for (size_t i = 0; i < count; i++)
	{
		result.push_back(options[i]);
	}

	BNFreeStringList(options, count);
	return result;
}


std::string TypeParser::FormatParseErrors(const std::vector<TypeParserError>& errors)
{
	size_t count;
	auto* apiErrors = AllocAPIStructList<TypeParserError>(errors, &count);
	char* formatted = BNFormatTypeParserParseErrors(apiErrors, count);
	FreeAPIStructList<TypeParserError>(apiErrors, count);

	std::string result = formatted ? formatted : "";
	BNFreeString(formatted);
	return result;
}


std::string TypeParser::GetName() const
{
	char* str = BNGetTypeParserName(m_object);
	std::string result = str;
	BNFreeString(str);
	return result;
}


bool TypeParser::GetOptionText(BNTypeParserOption option, std::string value, std::string& result) const
{
	// Default: Don't accept anything
	return false;
}


bool TypeParser::GetOptionTextCallback(void* ctxt, BNTypeParserOption option, const char* value,
	char** result)
{
	TypeParser* parser = (TypeParser*)ctxt;
	string resultCpp;
	if (!parser->GetOptionText(option, value, resultCpp))
	{
		return false;
	}
	*result = BNAllocString(resultCpp.c_str());
	return true;
}


bool TypeParser::PreprocessSourceCallback(void* ctxt,
	const char* source, const char* fileName, BNPlatform* platform,
	BNTypeContainer* existingTypes,
	const char* const* options, size_t optionCount,
	const char* const* includeDirs, size_t includeDirCount,
	char** output, BNTypeParserError** errors, size_t* errorCount
)
{
	TypeParser* parser = (TypeParser*)ctxt;

	vector<string> optionsCpp;
	optionsCpp.reserve(optionCount);
	for (size_t i = 0; i < optionCount; i ++)
	{
		optionsCpp.push_back(options[i]);
	}

	vector<string> includeDirsCpp;
	includeDirsCpp.reserve(includeDirCount);
	for (size_t i = 0; i < includeDirCount; i ++)
	{
		includeDirsCpp.push_back(includeDirs[i]);
	}

	std::string outputCpp;
	vector<TypeParserError> errorsCpp;
	bool success = parser->PreprocessSource(
		source,
		fileName,
		new CorePlatform(BNNewPlatformReference(platform)),
		ExistingTypesFromAPI(existingTypes),
		optionsCpp,
		includeDirsCpp,
		outputCpp,
		errorsCpp
	);

	if (success)
	{
		*output = BNAllocString(outputCpp.c_str());
	}
	else
	{
		*output = nullptr;
	}

	AllocAPIStructList<TypeParserError>(errorsCpp, errors, errorCount);

	return success;
}


bool TypeParser::ParseTypesFromSourceCallback(void* ctxt,
	const char* source, const char* fileName, BNPlatform* platform,
	BNTypeContainer* existingTypes,
	const char* const* options, size_t optionCount,
	const char* const* includeDirs, size_t includeDirCount,
	const char* autoTypeSource, BNTypeParserResult* result,
	BNTypeParserError** errors, size_t* errorCount
)
{
	TypeParser* parser = (TypeParser*)ctxt;

	vector<string> optionsCpp;
	optionsCpp.reserve(optionCount);
	for (size_t i = 0; i < optionCount; i ++)
	{
		optionsCpp.push_back(options[i]);
	}

	vector<string> includeDirsCpp;
	includeDirsCpp.reserve(includeDirCount);
	for (size_t i = 0; i < includeDirCount; i ++)
	{
		includeDirsCpp.push_back(includeDirs[i]);
	}

	TypeParserResult resultCpp;
	vector<TypeParserError> errorsCpp;
	bool success = parser->ParseTypesFromSource(
		source,
		fileName,
		new CorePlatform(BNNewPlatformReference(platform)),
		ExistingTypesFromAPI(existingTypes),
		optionsCpp,
		includeDirsCpp,
		autoTypeSource,
		resultCpp,
		errorsCpp
	);

	if (success)
	{
		*result = resultCpp.ToAPIStruct();
	}

	AllocAPIStructList<TypeParserError>(errorsCpp, errors, errorCount);

	return success;
}


bool TypeParser::ParseTypeStringCallback(void* ctxt,
	const char* source, BNPlatform* platform,
	BNTypeContainer* existingTypes,
	BNQualifiedNameAndType* result,
	BNTypeParserError** errors, size_t* errorCount
)
{
	TypeParser* parser = (TypeParser*)ctxt;

	QualifiedNameAndType resultCpp;
	vector<TypeParserError> errorsCpp;
	bool success = parser->ParseTypeString(
		source,
		new CorePlatform(BNNewPlatformReference(platform)),
		ExistingTypesFromAPI(existingTypes),
		resultCpp,
		errorsCpp
	);

	if (success)
	{
		result->name = resultCpp.name.ToAPIStruct();
		result->type = BNNewTypeReference(resultCpp.type->GetObject());
	}

	AllocAPIStructList<TypeParserError>(errorsCpp, errors, errorCount);

	return success;
}


void TypeParser::FreeStringCallback(void* ctxt, char* result)
{
	BNFreeString(result);
}


void TypeParser::FreeResultCallback(void* ctxt, BNTypeParserResult* result)
{
	TypeParserResult::FreeAPIStruct(result);
}


void TypeParser::FreeQualifiedNameAndTypeCallback(void* ctxt, BNQualifiedNameAndType* result)
{
	QualifiedName::FreeAPIStruct(&result->name);
	BNFreeType(result->type);
}


void TypeParser::FreeErrorListCallback(void* ctxt, BNTypeParserError* errors, size_t errorCount)
{
	FreeAPIStructList<TypeParserError>(errors, errorCount);
}


bool TypeParser::ParseTypesFromSourceFile(const string& fileName, Ref<Platform> platform,
	std::optional<TypeContainer> existingTypes, const vector<string>& options,
	const vector<string>& includeDirs, const string& autoTypeSource, TypeParserResult& result,
	vector<TypeParserError>& errors)
{
	if (!fs::is_regular_file(fileName))
	{
		errors.push_back(TypeParserError(FatalSeverity, string("error: argument '") + fileName + "' is not a file"));
		return false;
	}

	// Read file contents, then parse them
	FILE* fp = fopen(fileName.c_str(), "rb");
	if (!fp)
	{
		errors.push_back(TypeParserError(FatalSeverity, string("file '") + fileName + "' not found"));
		return false;
	}

	fseek(fp, 0, SEEK_END);
	long size = ftell(fp);
	if(size == -1)
	{
		errors.push_back(TypeParserError(FatalSeverity, string("error: unable to open '") + fileName));
		fclose(fp);
		return false;
	}
	fseek(fp, 0, SEEK_SET);

	char* data = new char[size + 2];
	if (fread(data, 1, size, fp) != (size_t)size)
	{
		errors.push_back(TypeParserError(FatalSeverity, string("error: file '") + fileName + "' could not be read"));
		delete[] data;
		fclose(fp);
		return false;
	}
	data[size++] = '\n';
	data[size] = 0;
	fclose(fp);

	bool ok = ParseTypesFromSource(data, fileName, platform, existingTypes, options, includeDirs, autoTypeSource, result, errors);
	delete[] data;
	return ok;
}


CoreTypeParser::CoreTypeParser(BNTypeParser* parser): TypeParser(parser)
{

}


bool CoreTypeParser::GetOptionText(BNTypeParserOption option, std::string value, std::string& result) const
{
	char* apiResult;
	if (!BNGetTypeParserOptionText(m_object, option, value.c_str(), &apiResult))
		return false;
	result = apiResult;
	BNFreeString(apiResult);
	return true;
}


bool CoreTypeParser::PreprocessSource(const std::string& source, const std::string& fileName,
	Ref<Platform> platform, std::optional<TypeContainer> existingTypes,
	const std::vector<std::string>& options, const std::vector<std::string>& includeDirs,
	std::string& output, std::vector<TypeParserError>& errors)
{
	BNTypeContainer* apiExistingTypes = (existingTypes.has_value() ? existingTypes->GetObject() : nullptr);

	const char** apiOptions = new const char*[options.size()];
	for (size_t i = 0; i < options.size(); ++i)
	{
		apiOptions[i] = options[i].c_str();
	}
	const char** apiIncludeDirs = new const char*[includeDirs.size()];
	for (size_t i = 0; i < includeDirs.size(); ++i)
	{
		apiIncludeDirs[i] = includeDirs[i].c_str();
	}

	char* apiOutput;
	BNTypeParserError* apiErrors;
	size_t errorCount;

	auto success = BNTypeParserPreprocessSource(m_object, source.c_str(), fileName.c_str(),
		platform->GetObject(), apiExistingTypes,
		apiOptions, options.size(), apiIncludeDirs, includeDirs.size(), &apiOutput,
		&apiErrors, &errorCount);

	delete [] apiOptions;
	delete [] apiIncludeDirs;

	auto parsedErrors = ParseAPIStructList<TypeParserError>(apiErrors, errorCount);
	errors.insert(errors.end(), parsedErrors.begin(), parsedErrors.end());
	BNFreeTypeParserErrors(apiErrors, errorCount);

	if (!success)
	{
		return false;
	}

	output = apiOutput;
	BNFreeString(apiOutput);
	return true;
}


bool CoreTypeParser::ParseTypesFromSource(const std::string& source, const std::string& fileName,
	Ref<Platform> platform, std::optional<TypeContainer> existingTypes,
	const std::vector<std::string>& options, const std::vector<std::string>& includeDirs,
	const std::string& autoTypeSource, TypeParserResult& result, std::vector<TypeParserError>& errors)
{
	BNTypeContainer* apiExistingTypes = (existingTypes.has_value() ? existingTypes->GetObject() : nullptr);

	const char** apiOptions = new const char*[options.size()];
	for (size_t i = 0; i < options.size(); ++i)
	{
		apiOptions[i] = options[i].c_str();
	}
	const char** apiIncludeDirs = new const char*[includeDirs.size()];
	for (size_t i = 0; i < includeDirs.size(); ++i)
	{
		apiIncludeDirs[i] = includeDirs[i].c_str();
	}

	BNTypeParserResult apiResult;
	BNTypeParserError* apiErrors;
	size_t errorCount;

	auto success = BNTypeParserParseTypesFromSource(m_object, source.c_str(), fileName.c_str(),
		platform->GetObject(), apiExistingTypes,
		apiOptions, options.size(), apiIncludeDirs, includeDirs.size(), autoTypeSource.c_str(), &apiResult,
		&apiErrors, &errorCount);

	delete [] apiOptions;
	delete [] apiIncludeDirs;

	auto parsedErrors = ParseAPIStructList<TypeParserError>(apiErrors, errorCount);
	errors.insert(errors.end(), parsedErrors.begin(), parsedErrors.end());
	BNFreeTypeParserErrors(apiErrors, errorCount);

	if (!success)
	{
		BNFreeTypeParserResult(&apiResult);
		return false;
	}

	result = TypeParserResult::FromAPIStruct(&apiResult);

	BNFreeTypeParserResult(&apiResult);
	return true;
}


bool CoreTypeParser::ParseTypeString(const std::string& source, Ref<Platform> platform,
	std::optional<TypeContainer> existingTypes,
	QualifiedNameAndType& result, std::vector<TypeParserError>& errors)
{
	BNTypeContainer* apiExistingTypes = (existingTypes.has_value() ? existingTypes->GetObject() : nullptr);

	BNQualifiedNameAndType apiResult;
	BNTypeParserError* apiErrors;
	size_t errorCount;

	auto success = BNTypeParserParseTypeString(m_object, source.c_str(), platform->GetObject(),
		apiExistingTypes, &apiResult,
		&apiErrors, &errorCount);

	auto parsedErrors = ParseAPIStructList<TypeParserError>(apiErrors, errorCount);
	errors.insert(errors.end(), parsedErrors.begin(), parsedErrors.end());
	BNFreeTypeParserErrors(apiErrors, errorCount);

	if (!success)
	{
		BNFreeQualifiedNameAndType(&apiResult);
		return false;
	}

	result.name = QualifiedName::FromAPIStruct(&apiResult.name);
	result.type = new Type(BNNewTypeReference(apiResult.type));
	BNFreeQualifiedNameAndType(&apiResult);

	return true;
}
