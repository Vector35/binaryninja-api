// Copyright (c) 2026 Vector 35 Inc
#pragma once

#include <binaryninjaapi.h>
#include <functional>
#include <map>
#include <vector>

namespace C166 {
enum ExtState { ExtNone = 0, ExtRegister = 1, ExtSegment = 2, ExtPage = 4, ExtAtomic = 8 };
constexpr uint32_t DynamicExtensionValue = 0x10000;

struct InstructionState {
  uint8_t ext_state = 0;
  uint8_t num_insns = 0;  // Following executed instructions still in the range.
  uint32_t pag10 = 0;
  uint32_t seg8 = 0;
};

struct ExtensionPrefix {
  uint8_t effects = 0;
  uint8_t count = 0;
  uint8_t length = 0;
  bool fromRegister = false;
  uint16_t value = 0;
};

struct ExtensionFunctionContext {
  BNFunction* owner = nullptr; // Identity only; the function owns this context.
  std::map<uint64_t, std::vector<InstructionState>> states;
  std::map<uint64_t, InstructionState> manual;
  bool hasExtensions = false;
};

bool DecodeExtensionPrefix(const uint8_t* data, size_t length, ExtensionPrefix& prefix);
void AnalyzeExtensions(BinaryNinja::Function* function, ExtensionFunctionContext& context);
InstructionState CurrentExtensionState();
BinaryNinja::ExprId ExtensionValue(BinaryNinja::LowLevelILFunction& il, uint32_t value);
bool LiftExtensionPrefix(const uint8_t* data, size_t& length, BinaryNinja::LowLevelILFunction& il);
bool LiftWithExtensionContext(const uint8_t* data, uint64_t address, size_t& length,
    BinaryNinja::LowLevelILFunction& il, const std::function<bool()>& lift);
bool LiftExtensionFunction(BinaryNinja::LowLevelILFunction* il, BinaryNinja::FunctionLifterContext& context,
    ExtensionFunctionContext* extensions);
bool TextWithExtensionContext(uint64_t address, ExtensionFunctionContext* context,
    const std::function<bool()>& render);
void ApplyExtensionOverride(BinaryNinja::BinaryView* view, uint64_t start, uint64_t length,
    uint8_t effects, uint32_t value = 0);
void LoadLegacyExtensionOverrides(BinaryNinja::BinaryView* view);
}  // namespace C166
