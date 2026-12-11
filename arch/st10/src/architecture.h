// Copyright (c) 2025. Battelle Energy Alliance, LLC
// ALL RIGHTS RESERVED

#ifndef ARCHITECTURE_H
#define ARCHITECTURE_H

#include <binaryninjaapi.h>
#include "extension.h"

namespace BN = BinaryNinja;

namespace C166 {
class C166Architecture : public BN::ArchitectureWithFunctionContext<ExtensionFunctionContext> {
 protected:
  static BNRegisterInfo RegisterInfo(uint32_t fullWidthReg, size_t offset,
                                      size_t size, bool zeroExtend = false);
  bool LiftInstruction(const uint8_t* data, uint64_t addr, size_t& len, BN::LowLevelILFunction& il);
  bool RenderInstruction(const uint8_t* data, uint64_t addr, size_t& len, std::vector<BN::InstructionTextToken>& result);

 public:
  explicit C166Architecture(const std::string& name);
  [[nodiscard]] size_t GetAddressSize() const override;
  [[nodiscard]] size_t GetDefaultIntegerSize() const override;
  [[nodiscard]] BNEndianness GetEndianness() const override;
  [[nodiscard]] size_t GetMaxInstructionLength() const override;
  [[nodiscard]] size_t GetInstructionAlignment() const override;
  bool SupportsStandaloneInstructionDecoding() const override { return false; }
  std::vector<uint32_t> GetAllRegisters() override;
  std::vector<uint32_t> GetFullWidthRegisters() override;
  std::vector<uint32_t> GetGlobalRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;
  std::string GetRegisterName(uint32_t reg) override;
  BNIntrinsicClass GetIntrinsicClass(uint32_t intrinsic) override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<uint32_t> GetAllIntrinsics() override;
  std::vector<BN::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BN::Confidence<BN::Ref<BN::Type>>> GetIntrinsicOutputs(uint32_t intrinsic) override;
  std::vector<uint32_t> GetAllFlags() override;
  std::string GetFlagName(uint32_t flag) override;
  std::vector<uint32_t> GetAllFlagWriteTypes() override;
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override;
  std::vector<uint32_t> GetFlagsWrittenByFlagWriteType(uint32_t flags) override;
  std::string GetFlagWriteTypeName(uint32_t flags) override;
  std::vector<uint32_t> GetFlagsRequiredForFlagCondition(
      BNLowLevelILFlagCondition cond, uint32_t semClass) override;

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                          BN::InstructionInfo& result) override;
  bool GetInstructionText(
      const uint8_t* data, uint64_t addr, size_t& len,
      std::vector<BN::InstructionTextToken>& result) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                 BN::LowLevelILFunction& il) override;
  void AnalyzeBasicBlocks(BN::Function* function, BN::BasicBlockAnalysisContext& context) override;
  bool LiftFunction(BN::LowLevelILFunction* function, BN::FunctionLifterContext& context) override;
  void FreeFunctionArchContext(ExtensionFunctionContext* context) override;
  bool GetInstructionTextWithContext(const uint8_t* data, uint64_t addr, size_t& len,
      ExtensionFunctionContext* context, std::vector<BN::InstructionTextToken>& result) override;

  uint32_t GetStackPointerRegister() override = 0;
};
}  // namespace C166

#endif  // ARCHITECTURE_H
