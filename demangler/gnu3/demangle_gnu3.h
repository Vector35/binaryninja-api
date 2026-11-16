// Copyright 2016-2026 Vector 35 Inc.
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

#pragma once
#include <functional>
#include <string_view>
#include <utility>

// Compiled directly into the core for performance reasons. It also works when
// compiled independently, but benchmarks after the DemangledTypeNode and
// template simplifier refactors showed approximately 25% better performance
// when compiled directly into the core instead of through the FFI.
#ifdef BINARYNINJACORE_LIBRARY
#include "binaryview.h"
#include "demangle.h"
#define BN BinaryNinjaCore
#define _STD_STRING BinaryNinjaCore::string
#define _STD_VECTOR BinaryNinjaCore::vector
#else
#include "binaryninjaapi.h"
#define BN BinaryNinja
#define _STD_STRING std::string
#define _STD_VECTOR std::vector
#endif

#include "demangler/demangled_reader.h"


class DemangleGNU3
{
public:
	using ParamList = _STD_VECTOR<DemangledTypeNode::Param>;
	using TypeNodeRef = DemangledTypeNode::NodeRef;
private:
	// Preserve the grammar production independently of the instantiated type
	// (e.g. T_ bound to an array, or a vector represented as an array node).
	enum class TypeProduction : uint8_t { Other, CvQualified, Array, Function, MemberFunction, Undeduced, TemplateArray };
	struct NodeRef
	{
		TypeNodeRef type;
		std::shared_ptr<ParamList> templatePack;
		size_t substitutionSlot = SIZE_MAX;
		bool emptyTemplatePack = false;
		bool templatePackExpansion = false;
		TypeProduction production = TypeProduction::Other;
		bool affectedByDeducedType = false;
		bool completeNestedName = false;
		uint8_t encodedIndirections = 0;

		NodeRef() = default;
		NodeRef(std::nullptr_t) {}
		NodeRef(TypeNodeRef typeRef): type(std::move(typeRef)) {}

		static NodeRef EmptyTemplatePack()
		{
			NodeRef ref;
			ref.emptyTemplatePack = true;
			return ref;
		}

		static NodeRef TemplateParamPack(ParamList args)
		{
			NodeRef ref;
			ref.templatePack = std::make_shared<ParamList>(std::move(args));
			ref.emptyTemplatePack = ref.templatePack->empty();
			for (auto& arg : *ref.templatePack)
			{
				if (arg.type)
				{
					ref.type = arg.type;
					break;
				}
			}
			return ref;
		}

		static NodeRef TemplateParamPackExpansion(ParamList args)
		{
			NodeRef ref = TemplateParamPack(std::move(args));
			ref.templatePackExpansion = true;
			return ref;
		}

		explicit operator bool() const { return type != nullptr; }
		[[nodiscard]] bool IsArray() const
		{
			return production == TypeProduction::Array || production == TypeProduction::TemplateArray;
		}
		[[nodiscard]] bool CanBeParameter() const
		{
			return production == TypeProduction::Other || production == TypeProduction::TemplateArray;
		}
		[[nodiscard]] bool IsTemplateParamPack() const { return templatePack != nullptr; }
		[[nodiscard]] bool IsTemplateParamPackExpansion() const { return templatePackExpansion; }
		DemangledTypeNode& operator*() const { return *type; }
		DemangledTypeNode* operator->() const { return type.get(); }
		operator TypeNodeRef() const { return type; }
	};
	using NodeRefList = _STD_VECTOR<NodeRef>;

	static constexpr size_t MAX_DEMANGLE_NODE_LENGTH = 8192;
	// Analysis workers can have 512 KiB stacks. Each grammar level can use
	// several parser and type-node frames, so leave room for finalization.
	static constexpr size_t MAX_DEMANGLE_NESTING_DEPTH = 128;
	_STD_STRING m_mangledName;
	DemangleReader m_reader{m_mangledName, MAX_DEMANGLE_NODE_LENGTH, false};
	std::reference_wrapper<BN::Platform> m_platform;
	NodeRefList m_substitute;
	// Clang ABI compatibility through version 6 assigns substitution slots
	// to auto and decltype(auto), which the current ABI treats as built-ins.
	bool m_numberDeducedTypes = false;
	size_t m_firstDeducedTypeSlot = SIZE_MAX;
	bool m_referencedDeducedTypeSlot = false;
	bool m_hasDeclaredTemplateArgument = false;
	bool m_nonCanonicalSubstitution = false;
	bool m_unscopedNestedTemplate = false;
	NodeRefList m_templateSubstitute;
	_STD_VECTOR<NodeRefList> m_functionSubstitute;
	NodeRef m_lastTypeRef;
	_STD_STRING m_lastName;
	bool m_isParameter;
	bool m_topLevel;
	bool m_isOperatorOverload;
	bool m_parsingLambdaParams;
	size_t m_lambdaTemplateParamBase;
	// Forward template reference support (for cv conversion operator types).
	// When m_permitForwardTemplateRefs is true, DemangleTemplateSubstitution()
	// returns a shared placeholder node instead of throwing for out-of-bounds
	// template params. m_pendingForwardRefs records those nodes so that
	// ResolveForwardTemplateRefs() can replace their contents once args are known.
	bool m_permitForwardTemplateRefs;
	size_t m_nestingDepth;
	struct ForwardRef
	{
		size_t index;
		NodeRef typeRef;
	};
	_STD_VECTOR<ForwardRef> m_pendingForwardRefs;
	using NestingGuard = DemangleNestingGuard<MAX_DEMANGLE_NESTING_DEPTH>;
	void ResolveForwardTemplateRefs(DemangledTypeNode& type, const ParamList& args);
	enum SymbolType { Function, FunctionWithReturn, Data, VTable, Rtti, Name};
	StringList DemangleBaseUnresolvedName();
	DemangledTypeNode DemangleUnresolvedType();
	_STD_STRING DemangleUnarySuffixExpression(std::string_view op);
	_STD_STRING DemangleUnaryPrefixExpression(std::string_view op, DemangledTypeNode* outNode = nullptr);
	_STD_STRING DemangleBinaryExpression(std::string_view op, DemangledTypeNode* outNode = nullptr);
	_STD_STRING DemangleUnaryPrefixType(std::string_view op);
	_STD_STRING DemangleTypeString();
	_STD_STRING DemangleExpressionList();
	DemangledTypeNode DemangleUnqualifiedName();
	_STD_STRING DemangleSourceName();
	_STD_STRING DemangleNumberAsString();
	_STD_STRING DemangleExpression(DemangledTypeNode* outNode = nullptr);
	_STD_STRING DemanglePrimaryExpression();
	NodeRef DemangleTemplateSubstitutionEntry(NodeRef* outTypeRef = nullptr);
	bool TryDemangleTemplateParamExpressionPackExpansion(_STD_STRING& expr, bool& emptyPack);
	DemangledTypeNode DemangleName(bool* mayHaveImplicitThis = nullptr, bool* hasExplicitObjectParameter = nullptr);
	DemangledTypeNode DemangleLocalName(bool* mayHaveImplicitThis, bool* hasExplicitObjectParameter);

	void DemangleCVQualifiers(bool& cnst, bool& vltl, bool& rstrct);
	DemangledTypeNode DemangleSubstitution(NodeRef* outTypeRef = nullptr);
	DemangledTypeNode DemangleTemplateSubstitution(NodeRef* outTypeRef = nullptr);
	void DemangleTemplateParamDecl();
	bool DemangleTemplateArg(ParamList& args);
	void DemangleTemplateArgs(ParamList& args);
	DemangledTypeNode DemangleParameterType();
	DemangledTypeNode DemangleFunction(bool cnst, bool vltl);
	DemangledTypeNode DemangleType(bool memberType = false);
	int64_t DemangleNumber();
	DemangledTypeNode DemangleNestedName();
	void PushEmptyTemplateParamSubstitution();
	NodeRef PushType(const DemangledTypeNode& type, TypeProduction production = TypeProduction::Other);
	NodeRef PushType(DemangledTypeNode&& type);
	NodeRef GetTypeRef(size_t ref);
	const DemangledTypeNode& GetType(size_t ref);
	bool AppendTemplateParamPackExpansion(ParamList& params, NodeRef expansion, bool functionParameter);

#ifdef GNUDEMANGLE_DEBUG
	const DemangledTypeNode& GetTemplateType(size_t ref);
	void PrintTables();
#endif

public:
	DemangleGNU3(BN::Platform& platform, _STD_STRING mangledName);
	void Reset(BN::Platform& platform, _STD_STRING mangledName, bool numberDeducedTypes = false);
	[[nodiscard]] bool HasNonCanonicalSubstitution() const { return m_nonCanonicalSubstitution; }
	[[nodiscard]] bool UsedUnscopedNestedTemplate() const { return m_unscopedNestedTemplate; }
	[[nodiscard]] bool MayUseLegacyDeducedTypeSlots() const
	{
		return m_referencedDeducedTypeSlot && !m_hasDeclaredTemplateArgument;
	}
	DemangledTypeNode DemangleSymbol(
		StringList& varName, bool simplifyTemplates = false, bool recoverImplicitThis = true);
	[[nodiscard]] std::string_view RemainingInput() const
	{
		return std::string_view(m_reader.GetRaw(), m_reader.Length());
	}
};


namespace DemangleGNU3Static
{
	bool IsGNU3MangledString(std::string_view name);
	bool DemangleGlobalHeader(_STD_STRING& name, _STD_STRING& header);
	std::optional<BN::DemanglerResult> Demangle(
		const BN::DemanglerConfig& config, std::string_view name, bool recoverImplicitThis = true);
}
