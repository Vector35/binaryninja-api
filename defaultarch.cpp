#include <map>
#include <set>
#include <queue>
#include <inttypes.h>
#include "binaryninjaapi.h"
#include "binaryninjacore.h"
#include "lowlevelilinstruction.h"

using namespace std;
using namespace BinaryNinja;

static bool GetNextFunctionAfterAddress(Ref<BinaryView> data, Ref<Platform> platform, uint64_t address, Ref<Function>& nextFunc)
{
	uint64_t nextFuncAddr = data->GetNextFunctionStartAfterAddress(address);
	nextFunc = data->GetAnalysisFunction(platform, nextFuncAddr);
	return nextFunc != nullptr;
}

static bool IsZeroConstant(LowLevelILInstruction expr)
{
	return ((expr.operation == LLIL_CONST) || (expr.operation == LLIL_CONST_PTR)) && (expr.GetConstant() == 0);
}


static bool ConstantCompare(LowLevelILInstruction expr, uint64_t value)
{
	return ((expr.operation == LLIL_CONST) || (expr.operation == LLIL_CONST_PTR)) && ((uint64_t)expr.GetConstant() == value);
}


static bool IsReturnAddressRegisterExpr(LowLevelILInstruction expr, const set<uint32_t>& returnAddressRegisters)
{
	switch (expr.operation)
	{
	case LLIL_REG:
		return returnAddressRegisters.count(expr.GetSourceRegister<LLIL_REG>()) != 0;
	case LLIL_ADD:
		return (IsReturnAddressRegisterExpr(expr.GetLeftExpr<LLIL_ADD>(), returnAddressRegisters)
				&& IsZeroConstant(expr.GetRightExpr<LLIL_ADD>()))
			|| (IsZeroConstant(expr.GetLeftExpr<LLIL_ADD>())
				&& IsReturnAddressRegisterExpr(expr.GetRightExpr<LLIL_ADD>(), returnAddressRegisters));
	case LLIL_SUB:
		return IsReturnAddressRegisterExpr(expr.GetLeftExpr<LLIL_SUB>(), returnAddressRegisters)
			&& IsZeroConstant(expr.GetRightExpr<LLIL_SUB>());
	default:
		return false;
	}
}


static void RemoveWrittenReturnAddressRegisters(LowLevelILInstruction instr, set<uint32_t>& returnAddressRegisters)
{
	switch (instr.operation)
	{
	case LLIL_SET_REG:
		returnAddressRegisters.erase(instr.GetDestRegister<LLIL_SET_REG>());
		break;
	case LLIL_SET_REG_SPLIT:
		returnAddressRegisters.erase(instr.GetHighRegister<LLIL_SET_REG_SPLIT>());
		returnAddressRegisters.erase(instr.GetLowRegister<LLIL_SET_REG_SPLIT>());
		break;
	default:
		break;
	}
}


static bool IsReturnAddressRegisterJumpOrReturn(LowLevelILInstruction instr, const set<uint32_t>& returnAddressRegisters)
{
	switch (instr.operation)
	{
	case LLIL_JUMP:
		return IsReturnAddressRegisterExpr(instr.GetDestExpr<LLIL_JUMP>(), returnAddressRegisters);
	case LLIL_RET:
		return IsReturnAddressRegisterExpr(instr.GetDestExpr<LLIL_RET>(), returnAddressRegisters);
	default:
		return false;
	}
}


// A call pushes the return address and jumps. If the first instruction at the call target throws that
// return address away (`add rsp, 8`), the call never returns to its fallthrough. It is a push and a jump,
// used only for its side effect on the CPU's return stack buffer. RSB-stuffing sequences are the real
// world case: ntoskrnl's KiFlushCurrentRsb (`add rsp, 8; call <prev>` chains) and Linux's
// `call 1f; int3; 1: add rsp, 8; lfence`.
//
// Returns true if the instruction at `target` is `sp = sp + k`, where k is a positive multiple of the
// address size. Only applies to architectures that keep the return address on the stack.
static bool CallTargetDiscardsReturnAddress(BinaryView* data, Architecture* arch, uint64_t target)
{
	if (arch->GetLinkRegister() != BN_INVALID_REGISTER)
		return false;

	DataBuffer buffer = data->ReadBuffer(target, arch->GetMaxInstructionLength());
	size_t len = buffer.GetLength();
	if (len == 0)
		return false;

	Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
	il->SetCurrentAddress(arch, target);
	if (!arch->GetInstructionLowLevelIL((const uint8_t*)buffer.GetData(), target, len, *il))
		return false;
	if (il->GetInstructionCount() != 1)
		return false;

	uint32_t sp = arch->GetStackPointerRegister();
	LowLevelILInstruction instr = (*il)[0];
	if ((instr.operation != LLIL_SET_REG) || (instr.GetDestRegister<LLIL_SET_REG>() != sp))
		return false;

	LowLevelILInstruction src = instr.GetSourceExpr<LLIL_SET_REG>();
	if (src.operation != LLIL_ADD)
		return false;
	LowLevelILInstruction left = src.GetLeftExpr<LLIL_ADD>();
	LowLevelILInstruction right = src.GetRightExpr<LLIL_ADD>();
	if ((left.operation != LLIL_REG) || (left.GetSourceRegister<LLIL_REG>() != sp) || (right.operation != LLIL_CONST))
		return false;

	int64_t amount = right.GetConstant();
	int64_t addressSize = (int64_t)arch->GetAddressSize();
	return (amount >= addressSize) && ((amount % addressSize) == 0);
}


// A retpoline replaces `jmp reg` with a call to a "setup" whose speculation is steered into a trap:
//
//     thunk:  call setup        ; pushes the address of the trap
//             <trap>            ; `pause; lfence; jmp $`, `int3`, ... (only reached speculatively)
//     setup:  mov [sp], reg     ; overwrite that return address with the target
//             ret               ; return into the target
//
// When the setup returns, the stack is exactly as it was before the call, with the target in place of
// the trap. So the call is `jmp reg`: it never returns to its fallthrough.
//
// Returns true, and the register holding the target, if the code at `target` is exactly
// `[sp] = reg; ret`, where reg is not the stack pointer. At a function's entry the register can only hold
// the caller's value, so this is the same shape that core's retpoline setup recognition rewrites inside a
// setup function.
static bool CallTargetIsRetpolineSetup(BinaryView* data, Architecture* arch, uint64_t target, uint32_t& targetReg)
{
	if (arch->GetLinkRegister() != BN_INVALID_REGISTER)
		return false;

	size_t maxLen = arch->GetMaxInstructionLength();
	DataBuffer buffer = data->ReadBuffer(target, maxLen * 2);
	size_t available = buffer.GetLength();
	if (available == 0)
		return false;
	const uint8_t* bytes = (const uint8_t*)buffer.GetData();

	Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
	il->SetCurrentAddress(arch, target);
	size_t storeLen = available;
	if (!arch->GetInstructionLowLevelIL(bytes, target, storeLen, *il) || (il->GetInstructionCount() != 1)
		|| (storeLen == 0) || (storeLen >= available))
		return false;

	size_t addressSize = arch->GetAddressSize();
	uint32_t sp = arch->GetStackPointerRegister();
	LowLevelILInstruction store = (*il)[0];
	if ((store.operation != LLIL_STORE) || (store.size != addressSize))
		return false;
	LowLevelILInstruction slot = store.GetDestExpr<LLIL_STORE>();
	LowLevelILInstruction value = store.GetSourceExpr<LLIL_STORE>();
	if ((slot.operation != LLIL_REG) || (slot.GetSourceRegister<LLIL_REG>() != sp))
		return false;
	if ((value.operation != LLIL_REG) || (value.size != addressSize))
		return false;
	// `mov [sp], sp` stores the stack pointer as decremented by the call, which `jmp sp` would not
	// reproduce, so only other registers are a target.
	if (arch->GetRegisterInfo(value.GetSourceRegister<LLIL_REG>()).fullWidthRegister == sp)
		return false;

	uint64_t retAddr = target + storeLen;
	il->SetCurrentAddress(arch, retAddr);
	size_t retLen = available - storeLen;
	if (!arch->GetInstructionLowLevelIL(bytes + storeLen, retAddr, retLen, *il) || (il->GetInstructionCount() != 2))
		return false;
	if ((*il)[1].operation != LLIL_RET)
		return false;

	targetReg = value.GetSourceRegister<LLIL_REG>();
	return true;
}


// A whole retpoline thunk (see above), such as `__x86_indirect_thunk_rax` or `__llvm_retpoline_r11`:
//
//     thunk:  call setup        ; the call into the thunk pushed the caller's return address; this
//             <trap>            ; pushes a second one, which setup replaces with the target
//     setup:  mov [sp], reg
//             ret
//
// Entering the thunk with `call thunk` therefore transfers to `reg` with only the caller's return
// address on the stack and no register or flag changed: it is `call reg`. Entering it with `jmp thunk` is
// `jmp reg`. The setup's store leaves the target in the dead slot below the stack pointer, which is
// not modeled (the same as the return address of a call).
//
// Returns true, and the register, if the code at `target` is a direct call to a setup a short distance
// ahead (past the trap) that CallTargetIsRetpolineSetup verifies. The thunk is matched by its code, not
// its name, and any register can be the target, so this covers every register's thunk.
static bool TargetIsRetpolineThunk(BinaryView* data, Architecture* arch, uint64_t target, uint32_t& targetReg)
{
	if (arch->GetLinkRegister() != BN_INVALID_REGISTER)
		return false;

	DataBuffer buffer = data->ReadBuffer(target, arch->GetMaxInstructionLength());
	size_t len = buffer.GetLength();
	if (len == 0)
		return false;

	Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
	il->SetCurrentAddress(arch, target);
	if (!arch->GetInstructionLowLevelIL((const uint8_t*)buffer.GetData(), target, len, *il)
		|| (il->GetInstructionCount() != 1) || (len == 0))
		return false;

	LowLevelILInstruction call = (*il)[0];
	if (call.operation != LLIL_CALL)
		return false;
	LowLevelILInstruction dest = call.GetDestExpr<LLIL_CALL>();
	if ((dest.operation != LLIL_CONST_PTR) && (dest.operation != LLIL_CONST))
		return false;

	// The setup follows the trap, which follows the call. Known traps are a few bytes long.
	const uint64_t maxTrapLength = 64;
	uint64_t setup = dest.GetConstant();
	if ((setup < target + len) || (setup > target + len + maxTrapLength))
		return false;

	return CallTargetIsRetpolineSetup(data, arch, setup, targetReg);
}


// A return thunk replaces a function's `ret` with `jmp thunk`, where the thunk performs the return. With
// the return-thunk mitigation in Linux and Xen (`-mfunction-return=thunk-extern`), the static body of
// `__x86_return_thunk` is a plain `ret` (followed by an `int3` speculation trap that is never reached).
// Jumping to a plain `ret` leaves the stack untouched, so the `ret` pops the jumping function's own
// return address: the jump is that function's return, not a tail call.
//
// Returns true if the instruction at `target` lifts to exactly `ret` through a popped return address
// (`<return> jump(pop)`). `ret imm` and anything else that adjusts the stack does not match. Only applies
// to architectures that keep the return address on the stack. The thunk is matched by its code, not its
// name, so a jump to any function whose body is a plain `ret` (an empty function) matches too. The
// lifter does not apply this to a jump at the jumping function's entry; see the scope note there.
static bool BranchTargetIsReturn(BinaryView* data, Architecture* arch, uint64_t target)
{
	if (arch->GetLinkRegister() != BN_INVALID_REGISTER)
		return false;

	DataBuffer buffer = data->ReadBuffer(target, arch->GetMaxInstructionLength());
	size_t len = buffer.GetLength();
	if (len == 0)
		return false;

	Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
	il->SetCurrentAddress(arch, target);
	if (!arch->GetInstructionLowLevelIL((const uint8_t*)buffer.GetData(), target, len, *il))
		return false;
	if (il->GetInstructionCount() != 1)
		return false;

	LowLevelILInstruction ret = (*il)[0];
	if (ret.operation != LLIL_RET)
		return false;
	LowLevelILInstruction dest = ret.GetDestExpr<LLIL_RET>();
	return (dest.operation == LLIL_POP) && (dest.size == arch->GetAddressSize());
}


void Architecture::DefaultAnalyzeBasicBlocks(Function* function, BasicBlockAnalysisContext& context)
{
	auto data = function->GetView();
	queue<ArchAndAddr> blocksToProcess;
	map<ArchAndAddr, Ref<BasicBlock>> instrBlocks;
	set<ArchAndAddr> seenBlocks;

	bool guidedAnalysisMode = context.GetGuidedAnalysisMode();
	bool triggerGuidedOnInvalidInstruction = context.GetTriggerGuidedOnInvalidInstruction();
	bool translateTailCalls = context.GetTranslateTailCalls();
	bool disallowBranchToString = context.GetDisallowBranchToString();

	auto& indirectBranches = context.GetIndirectBranches();
	auto& indirectNoReturnCalls = context.GetIndirectNoReturnCalls();

	auto& contextualFunctionReturns = context.GetContextualReturns();

	auto& directRefs = context.GetDirectCodeReferences();
	auto& directNoReturnCalls = context.GetDirectNoReturnCalls();
	auto& haltedDisassemblyAddresses = context.GetHaltedDisassemblyAddresses();
	auto& inlinedUnresolvedIndirectBranches = context.GetInlinedUnresolvedIndirectBranches();

	Ref<LifterInstructionData> instrData = context.GetLifterInstructionData();

	bool hasInvalidInstructions = false;
	set<ArchAndAddr> guidedSourceBlockTargets;
	auto guidedSourceBlocks = function->GetGuidedSourceBlocks();
	set<ArchAndAddr> guidedSourceBlocksSet;
	for (const auto& block : guidedSourceBlocks)
		guidedSourceBlocksSet.insert(block);

	BNStringReference strRef;
	auto targetExceedsByteLimit = [](const BNStringReference& strRef) {
			size_t byteLimit = 8;
			if (strRef.type == Utf16String) byteLimit *= 2;
			else if (strRef.type == Utf32String) byteLimit *= 4;
			return (strRef.length >= byteLimit);
	};

	// Start by processing the entry point of the function
	Ref<Platform> funcPlatform = function->GetPlatform();
	auto start = function->GetStart();
	blocksToProcess.emplace(funcPlatform->GetArchitecture(), start);
	seenBlocks.emplace(funcPlatform->GetArchitecture(), start);

	// Only validate that branch destinations are executable if the start of the function is executable. This allows
	// data to be disassembled manually
	bool validateExecutable = data->IsOffsetExecutable(start);

	bool fastValidate = false;
	uint64_t fastEndAddr = 0;
	uint64_t fastStartAddr = UINT64_MAX;
	if (validateExecutable)
	{
		// Extract the bounds of the section containing this
		// function, to avoid calling into the BinaryView on
		// every instruction.
		for (auto& sec : data->GetSectionsAt(start))
		{
			if (sec->GetSemantics() == ReadOnlyDataSectionSemantics)
				continue;
			if (sec->GetSemantics() == ReadWriteDataSectionSemantics)
				continue;
			if (!data->IsOffsetBackedByFile(sec->GetStart()))
				continue;
			if (!data->IsOffsetExecutable(sec->GetStart()))
				continue;
			if (fastStartAddr > sec->GetStart())
				fastStartAddr = sec->GetStart();
			if (fastEndAddr < (sec->GetEnd() - 1))
			{
				fastEndAddr = sec->GetEnd() - 1;
				Ref<Segment> segment = data->GetSegmentAt(fastEndAddr);
				if (segment)
					fastEndAddr = (std::min)(fastEndAddr, segment->GetDataEnd() - 1);
			}
			fastValidate = true;
			break;
		}
	}

	uint64_t totalSize = 0;
	uint64_t maxSize = context.GetMaxFunctionSize();
	bool maxSizeReached = false;
	while (blocksToProcess.size() != 0)
	{
		if (data->AnalysisIsAborted())
			return;

		// Get the next block to process
		ArchAndAddr location = blocksToProcess.front();
		ArchAndAddr instructionGroupStart = location;
		blocksToProcess.pop();

		bool isGuidedSourceBlock = guidedSourceBlocksSet.count(location) ? true : false;

		// Create a new basic block
		Ref<BasicBlock> block = context.CreateBasicBlock(location.arch, location.address);

		// Get the next function to prevent disassembling into the next function if the block falls through
		Ref<Function> nextFunc;
		bool hasNextFunc = GetNextFunctionAfterAddress(data, funcPlatform, location.address, nextFunc);
		uint64_t nextFuncAddr = (hasNextFunc && nextFunc) ? nextFunc->GetStart() : 0;
		set<Ref<Function>> calledFunctions;

		// we mostly only case if this is 0, or more than 0. after handling an instruction,
		// we decrement. the architecture can change this value arbitrarily during callbacks.
		uint8_t delaySlotCount = 0;
		bool delayInstructionEndsBlock = false;

		// Disassemble the instructions in the block
		while (true)
		{
			if (data->AnalysisIsAborted())
				return;

			if (!delaySlotCount)
			{
				auto blockIter = instrBlocks.find(location);
				if (blockIter != instrBlocks.end())
				{
					// This instruction has already been seen, go to it directly insread of creating a copy
					Ref<BasicBlock> targetBlock = blockIter->second;
					if (targetBlock->GetStart() == location.address)
					{
						// Instruction is the start of a block, add an unconditional branch to it
						block->AddPendingOutgoingEdge(UnconditionalBranch, location.address, nullptr,
							(block->GetStart() != location.address));
						break;
					}
					else
					{
						// Instruction is in the middle of a block, need to split the basic block into two
						Ref<BasicBlock> splitBlock = context.CreateBasicBlock(location.arch, location.address);
						if (instrData)
						{
							// Copy before appending, as Append can invalidate the span returned by Get
							std::span<const uint8_t> tail = instrData->Get(targetBlock, location.address);
							std::vector<uint8_t> splitData(tail.begin(), tail.end());
							instrData->Append(splitBlock, splitData);
						}
						splitBlock->SetFallThroughToFunction(targetBlock->IsFallThroughToFunction());
						splitBlock->SetUndeterminedOutgoingEdges(targetBlock->HasUndeterminedOutgoingEdges());
						splitBlock->SetCanExit(targetBlock->CanExit());
						splitBlock->SetEnd(targetBlock->GetEnd());

						targetBlock->SetFallThroughToFunction(false);
						targetBlock->SetUndeterminedOutgoingEdges(false);
						targetBlock->SetCanExit(true);
						targetBlock->SetEnd(location.address);

						// Place instructions after the split point into the new block
						for (size_t j = location.address; j < splitBlock->GetEnd(); j++)
						{
							auto k = instrBlocks.find(ArchAndAddr(location.arch, j));
							if ((k != instrBlocks.end()) && (k->second == targetBlock))
								k->second = splitBlock;
						}

						for (auto& k : targetBlock->GetPendingOutgoingEdges())
							splitBlock->AddPendingOutgoingEdge(k.type, k.target, k.arch, k.fallThrough);
						targetBlock->ClearPendingOutgoingEdges();
						targetBlock->AddPendingOutgoingEdge(UnconditionalBranch, location.address, nullptr, true);

						// Mark the new block so that it will not be processed again
						seenBlocks.insert(location);
						context.AddFunctionBasicBlock(splitBlock);

						// Add an outgoing edge from the current block to the new block
						block->AddPendingOutgoingEdge(UnconditionalBranch, location.address);
						break;
					}
				}
			}

			uint8_t opcode[BN_MAX_INSTRUCTION_LENGTH];
			size_t maxLen = data->Read(opcode, location.address, location.arch->GetMaxInstructionLength());
			if (maxLen == 0)
			{
				string text = fmt::format("Could not read instruction at {:#x}", location.address);
				function->CreateAutoAddressTag(location.arch, location.address, "Invalid Instruction", text, true);
				if (location.arch->GetInstructionAlignment() == 0)
					location.address++;
				else
					location.address += location.arch->GetInstructionAlignment();
				block->SetHasInvalidInstructions(true);
				break;
			}

			InstructionInfo info;
			info.delaySlots = delaySlotCount;
			if (!location.arch->GetInstructionInfo(opcode, location.address, maxLen, info))
			{
				string text = fmt::format("Could not get instruction info at {:#x}", location.address);
				function->CreateAutoAddressTag(location.arch, location.address, "Invalid Instruction", text, true);
				if (location.arch->GetInstructionAlignment() == 0)
					location.address++;
				else
					location.address += location.arch->GetInstructionAlignment();
				block->SetHasInvalidInstructions(true);
				break;
			}

			// The instruction is invalid if it has no length or is above maximum length
			if ((info.length == 0) || (info.length > maxLen))
			{
				string text = fmt::format("Instruction of invalid length at {:#x}", location.address);
				function->CreateAutoAddressTag(location.arch, location.address, "Invalid Instruction", text, true);
				if (location.arch->GetInstructionAlignment() == 0)
					location.address++;
				else
					location.address += location.arch->GetInstructionAlignment();
				block->SetHasInvalidInstructions(true);
				break;
			}

			// Instruction is invalid when straddling a boundary to a section that is non-code, or not back by file
			uint64_t instrEnd = location.address + info.length - 1;
			bool slowPath = !fastValidate || (instrEnd < fastStartAddr) || (instrEnd > fastEndAddr);
			if (slowPath &&
				((!data->IsOffsetCodeSemantics(instrEnd) && data->IsOffsetCodeSemantics(location.address)) ||
				(!data->IsOffsetBackedByFile(instrEnd) && data->IsOffsetBackedByFile(location.address))))
			{
				string text = fmt::format("Instruction at {:#x} straddles a non-code section", location.address);
				function->CreateAutoAddressTag(location.arch, location.address, "Invalid Instruction", text, true);
				if (location.arch->GetInstructionAlignment() == 0)
					location.address++;
				else
					location.address += location.arch->GetInstructionAlignment();
				block->SetHasInvalidInstructions(true);
				break;
			}

			bool endsBlock = false;
			ArchAndAddr target;
			map<ArchAndAddr, set<ArchAndAddr>>::const_iterator indirectBranchIter, endIter;
			if (!delaySlotCount)
			{
				// Register the address as belonging to this block if not in a delay slot,
				// this prevents basic blocks from being split between an instruction and
				// any of its delay slots
				instrBlocks[location] = block;

				// Keep track of where the current 'group' of instructions started. A 'group'
				// is an instruction and all of its delay slot instructions.
				instructionGroupStart = location;

				// Don't process branches in delay slots
				for (size_t i = 0; i < info.branchCount; i++)
				{
					bool fastPath;
					if (info.branchType[i] == FalseBranch)
					{
						bool continuingException = false;
						for (size_t j = 0; j < info.branchCount; j++)
							if (info.branchType[j] == ModeledExceptionBranch)
							{
								auto model = function->GetExceptionModel(info.branchTarget[j], info.branchImmediate[j]);
								continuingException = model && model->continuation == ContinueAfterException;
							}
						if (continuingException)
							continue;
					}

					auto handleAsFallback = [&]() {
						// Undefined type or target, check for targets from analysis and stop disassembling this block
						endsBlock = true;

						if (info.branchType[i] == IndirectBranch)
						{
							// Indirect calls need not end the block early.
							Ref<LowLevelILFunction> ilFunc = new LowLevelILFunction(location.arch, nullptr);
							location.arch->GetInstructionLowLevelIL(opcode, location.address, maxLen, *ilFunc);
							for (size_t idx = 0; idx < ilFunc->GetInstructionCount(); idx++)
							{
								if ((*ilFunc)[idx].operation == LLIL_CALL)
								{
									endsBlock = false;
									break;
								}
							}
						}

						indirectBranchIter = indirectBranches.find(location);
						endIter = indirectBranches.end();
						if (indirectBranchIter != endIter)
						{
							for (auto& branch : indirectBranchIter->second)
							{
								directRefs[branch.address].emplace(location);
								Ref<Platform> targetPlatform = funcPlatform;
								if (branch.arch != function->GetArchitecture())
									targetPlatform = funcPlatform->GetRelatedPlatform(branch.arch);

								// Normal analysis should not inline indirect targets that are function starts
								if (translateTailCalls && data->GetAnalysisFunction(targetPlatform, branch.address))
									continue;

								if (isGuidedSourceBlock)
									guidedSourceBlockTargets.insert(branch);

								block->AddPendingOutgoingEdge(IndirectBranch, branch.address, branch.arch);
								if (seenBlocks.count(branch) == 0)
								{
									blocksToProcess.push(branch);
									seenBlocks.insert(branch);
								}
							}
						}
						else if (info.branchType[i] == ExceptionBranch)
						{
							block->SetCanExit(false);
						}
						else if (info.branchType[i] == FunctionReturn && function->CanReturn().GetValue())
						{
							// Support for contextual function returns. This is mainly used for ARM/Thumb with 'blx lr'. It's most common for this to be treated
							// as a function return, however it can also be a function call. For now this transform is described as follows:
							// 1) Architecture lifts a call instruction as LLIL_CALL with a branch type of FunctionReturn
							// 2) By default, contextualFunctionReturns is used to translate this to a LLIL_RET (conservative)
							// 3) Downstream analysis uses dataflow to validate the return target
							// 4) If the target is not the ReturnAddressValue, then we avoid the translation to a return and leave the instruction as a call
							if (auto it = contextualFunctionReturns.find(location); it != contextualFunctionReturns.end())
								endsBlock = it->second;
							else
							{
								Ref<LowLevelILFunction> ilFunc = new LowLevelILFunction(location.arch, nullptr);
								location.arch->GetInstructionLowLevelIL(opcode, location.address, maxLen, *ilFunc);
								// A linked return may save its target and update the link register before the call.
								// Match the final call, which is the instruction translated to LLIL_RET during lifting.
								if (ilFunc->GetInstructionCount()
									&& ((*ilFunc)[ilFunc->GetInstructionCount() - 1].operation == LLIL_CALL))
									contextualFunctionReturns[location] = true;
							}
						}
						else
						{
							// If analysis did not find any valid branch targets, don't assume anything about global
							// function state, such as __noreturn analysis, since we can't see the entire function->
							block->SetUndeterminedOutgoingEdges(true);
						}
					};

					switch (info.branchType[i])
					{
					case UnconditionalBranch:
					case TrueBranch:
					case FalseBranch:
						// Normal branch, resume disassembly at targets
						endsBlock = true;
						// Target of a call instruction, add the function to the analysis
						if (data->IsOffsetExternSemantics(info.branchTarget[i]))
						{
							// Deal with direct pointers into the extern section
							DataVariable dataVar;
							if (data->GetDataVariableAtAddress(info.branchTarget[i], dataVar)
								&& (dataVar.address == info.branchTarget[i]) && dataVar.type.GetValue()
								&& (dataVar.type->GetClass() == FunctionTypeClass))
							{
								directRefs[info.branchTarget[i]].emplace(location);
								if (!dataVar.type->CanReturn())
								{
									directNoReturnCalls.insert(location);
									endsBlock = true;
									block->SetCanExit(false);
								}
							}
							break;
						}

						fastPath = fastValidate && (info.branchTarget[i] >= fastStartAddr) && (info.branchTarget[i] <= fastEndAddr);
						if (fastPath || (data->IsValidOffset(info.branchTarget[i]) &&
							data->IsOffsetBackedByFile(info.branchTarget[i]) &&
							((!validateExecutable) || data->IsOffsetExecutable(info.branchTarget[i]))))
						{
							target = ArchAndAddr(info.branchArch[i] ? new CoreArchitecture(info.branchArch[i]) : location.arch, info.branchTarget[i]);

							// Check if valid target
							if (data->ShouldSkipTargetAnalysis(location, function, instrEnd, target))
								break;

							Ref<Platform> targetPlatform = funcPlatform;
							if (target.arch != funcPlatform->GetArchitecture())
								targetPlatform = funcPlatform->GetRelatedPlatform(target.arch);

							directRefs[info.branchTarget[i]].insert(location);

							auto otherFunc = function->GetCalleeForAnalysis(targetPlatform, target.address, true);
							if (translateTailCalls && targetPlatform && otherFunc && (otherFunc->GetStart() != function->GetStart()))
							{
								calledFunctions.insert(otherFunc);
								if (info.branchType[i] == UnconditionalBranch)
								{
									if (!otherFunc->CanReturn() && !otherFunc->IsInlinedDuringAnalysis().GetValue())
									{
										directNoReturnCalls.insert(location);
										endsBlock = true;
										block->SetCanExit(false);
									}

									break;
								}
							}
							else if (disallowBranchToString && data->GetStringAtAddress(target.address, strRef) && targetExceedsByteLimit(strRef))
							{
								BNLogInfo("Not adding branch target from 0x%" PRIx64 " to string at 0x%" PRIx64
									" length:%zu",
									location.address, target.address, strRef.length);
								break;
							}
							else
							{
								if (isGuidedSourceBlock)
									guidedSourceBlockTargets.insert(target);

								block->AddPendingOutgoingEdge(info.branchType[i], target.address, target.arch);
								// Add the block to the list of blocks to process if it is not already processed
								if (seenBlocks.count(target) == 0)
								{
									blocksToProcess.push(target);
									seenBlocks.insert(target);
								}
							}
						}
						break;

					case CallDestination:
						// Target of a call instruction, add the function to the analysis
						if (data->IsOffsetExternSemantics(info.branchTarget[i]))
						{
							// Deal with direct pointers into the extern section
							DataVariable dataVar;
							if (data->GetDataVariableAtAddress(info.branchTarget[i], dataVar)
								&& (dataVar.address == info.branchTarget[i]) && dataVar.type.GetValue()
								&& (dataVar.type->GetClass() == FunctionTypeClass))
							{
								directRefs[info.branchTarget[i]].emplace(location);
								if (!dataVar.type->CanReturn())
								{
									directNoReturnCalls.insert(location);
									endsBlock = true;
									block->SetCanExit(false);
								}
								// No need to add the target to the calledFunctions list since a call to external code
								// can never be the 'next' function
							}
							break;
						}

						fastPath = fastValidate && (info.branchTarget[i] >= fastStartAddr) && (info.branchTarget[i] <= fastEndAddr);
						if (fastPath || (data->IsValidOffset(info.branchTarget[i]) && data->IsOffsetBackedByFile(info.branchTarget[i]) &&
							((!validateExecutable) || data->IsOffsetExecutable(info.branchTarget[i]))))
						{
							target = ArchAndAddr(info.branchArch[i] ? new CoreArchitecture(info.branchArch[i]) : location.arch, info.branchTarget[i]);

							if (!fastPath && !data->IsOffsetCodeSemantics(target.address) && data->IsOffsetCodeSemantics(location.address))
							{
								string message = fmt::format("Non-code call target {:#x}", target.address);
								function->CreateAutoAddressTag(target.arch, location.address, "Non-code Branch", message, true);
								break;
							}

							Ref<Platform> platform = funcPlatform;
							if (target.arch != platform->GetArchitecture())
							{
								platform = funcPlatform->GetRelatedPlatform(target.arch);
								if (!platform)
									platform = funcPlatform;
							}

							// Check if valid target
							if (data->ShouldSkipTargetAnalysis(location, function, instrEnd, target))
								break;

							// A call whose target immediately discards the return address never returns
							// here, so it is a push and a jump. Follow it as a branch within this function
							// (no fallthrough, no function at the target). The lifter recognizes this edge
							// and emits the stack adjustment and the jump in place of the call.
							if (CallTargetDiscardsReturnAddress(data, target.arch, target.address))
							{
								if (isGuidedSourceBlock)
									guidedSourceBlockTargets.insert(target);

								directRefs[target.address].insert(location);
								endsBlock = true;
								block->AddPendingOutgoingEdge(UnconditionalBranch, target.address, target.arch);
								if (seenBlocks.count(target) == 0)
								{
									blocksToProcess.push(target);
									seenBlocks.insert(target);
								}
								break;
							}

							// A call to a retpoline setup is `jmp reg` (see CallTargetIsRetpolineSetup). End the
							// block here like an unresolved indirect jump: no fallthrough (the trap after the
							// call is only reached speculatively) and no function at the setup. The lifter
							// emits the jump in place of the call.
							if (uint32_t targetReg; CallTargetIsRetpolineSetup(data, target.arch, target.address, targetReg))
							{
								directRefs[target.address].insert(location);
								endsBlock = true;
								block->SetUndeterminedOutgoingEdges(true);
								break;
							}

							Ref<Function> func = data->AddFunctionForAnalysis(platform, target.address, true);
							if (!func)
							{
								if (!data->IsOffsetBackedByFile(target.address))
									BNLogError("Function at 0x%" PRIx64 " failed to add target not backed by file.", function->GetStart());
								break;
							}


							// Add function as an early reference in case it gets updated before this
							// function finishes analysis.
							context.AddTempOutgoingReference(func);

							calledFunctions.emplace(func);

							directRefs[target.address].emplace(location);
							if (!func->CanReturn())
							{
								if (func->IsInlinedDuringAnalysis().GetValue() && func->HasUnresolvedIndirectBranches())
								{
									auto unresolved = func->GetUnresolvedIndirectBranches();
									if (unresolved.size() == 1)
									{
										inlinedUnresolvedIndirectBranches[location] = *unresolved.begin();
										handleAsFallback();
										break;
									}
								}

								directNoReturnCalls.insert(location);
								endsBlock = true;
								block->SetCanExit(false);
							}
						}
						break;

					case ModeledExceptionBranch:
					{
						auto model = function->GetExceptionModel(info.branchTarget[i], info.branchImmediate[i]);
						if (!model || model->continuation == TerminateAfterException)
						{
							endsBlock = true;
							block->SetCanExit(false);
							if (!model)
								block->SetUndeterminedOutgoingEdges(true);
						}
						break;
					}

					case SystemCall:
						break;

					default:
						handleAsFallback();
						break;
					}
				}
			}

			if (indirectNoReturnCalls.count(location))
			{
				// Conditional Call Support (Part 1)
				// Do not halt basic block analysis if this is a conditional call to a function that is 'no return'
				// This works for both direct and indirect calls.
				// Note: Do not lift a conditional call (direct or not) with branch information.
				Ref<LowLevelILFunction> ilFunc = new LowLevelILFunction(location.arch, nullptr);
				ilFunc->SetCurrentAddress(location.arch, location.address);
				location.arch->GetInstructionLowLevelIL(opcode, location.address, maxLen, *ilFunc);
				if (!(ilFunc->GetInstructionCount() && ((*ilFunc)[0].operation == LLIL_IF)))
				{
					endsBlock = true;
					block->SetCanExit(false);
				}
			}

			location.address += info.length;
			if (instrData)
				instrData->Append(block, std::span<const uint8_t>(opcode, info.length));

			if (endsBlock && !info.delaySlots)
				break;

			// Respect the 'analysis.limits.maxFunctionSize' setting while allowing for overridable behavior as well.
			// We prefer to allow disassembly when function analysis is disabled, but only up to the maximum size.
			// The log message and tag are generated in ProcessAnalysisSkip
			totalSize += info.length;
			auto analysisSkipOverride = context.GetAnalysisSkipOverride();
			if (analysisSkipOverride == NeverSkipFunctionAnalysis)
				maxSize = 0;
			else if (!maxSize && (analysisSkipOverride == AlwaysSkipFunctionAnalysis))
				maxSize = context.GetMaxFunctionSize();

			if (maxSize && (totalSize > maxSize))
			{
				maxSizeReached = true;
				break;
			}

			if (delaySlotCount)
			{
				delaySlotCount--;
				if (!delaySlotCount && delayInstructionEndsBlock)
					break;
			}
			else
			{
				delaySlotCount = info.delaySlots;
				delayInstructionEndsBlock = endsBlock;
			}

			if (block->CanExit() && translateTailCalls && !delaySlotCount && hasNextFunc && (location.address == nextFuncAddr))
			{
				// Falling through into another function->  Don't consider this a tail call if the current block
				// called the function, as this indicates a get PC construct.
				if (calledFunctions.count(nextFunc) == 0)
				{
					block->SetFallThroughToFunction(true);
					if (!nextFunc->CanReturn())
					{
						directNoReturnCalls.insert(instructionGroupStart);
						block->SetCanExit(false);
					}
					break;
				}
				hasNextFunc = GetNextFunctionAfterAddress(data, funcPlatform, location.address, nextFunc);
				nextFuncAddr = (hasNextFunc && nextFunc) ? nextFunc->GetStart() : 0;
			}
		}

		if (location.address != block->GetStart())
		{
			// Block has one or more instructions, add it to the fucntion
			block->SetEnd(location.address);
			context.AddFunctionBasicBlock(block);
		}

		if (maxSizeReached)
			break;

		if (triggerGuidedOnInvalidInstruction && block->HasInvalidInstructions())
			hasInvalidInstructions = true;

		if (guidedAnalysisMode || hasInvalidInstructions || guidedSourceBlocksSet.size())
		{
			queue<ArchAndAddr> guidedBlocksToProcess;
			while (!blocksToProcess.empty())
			{
				auto i = blocksToProcess.front();
				blocksToProcess.pop();
				if (guidedSourceBlockTargets.count(i))
					guidedBlocksToProcess.emplace(i);
				else
					haltedDisassemblyAddresses.emplace(i);
			}
			blocksToProcess = guidedBlocksToProcess;
		}
	}

	if (maxSizeReached)
		context.SetMaxSizeReached(true);

	// Finalize the function basic block list
	context.Finalize();
}


void Architecture::DefaultAnalyzeBasicBlocksCallback(BNFunction* function, BNBasicBlockAnalysisContext* context)
{
	Ref<Function> func(new Function(BNNewFunctionReference(function)));
	BasicBlockAnalysisContext abbc(context);
	Architecture::DefaultAnalyzeBasicBlocks(func, abbc);
}


static void ApplyExternPointerForRelocation(
	int64_t operand, LowLevelILFunction& il, size_t start, size_t end, Ref<Relocation> relocation, Ref<Logger> logger)
{
	ExprId id = (ExprId)-1;
	uint64_t offset = 0;
	size_t size = 0;

	uint64_t relocStart = relocation->GetAddress();
	uint64_t relocEnd = relocStart + relocation->GetInfo().size;

	if (operand == BN_AUTOCOERCE_EXTERN_PTR)
	{
		// Go through all expressions looking for just one LLIL_CONST expression
		size_t count = 0;
		for (size_t i = start; i < end; i++)
		{
			auto instr = il.GetInstruction(i);

			// because multiple instructions can be lifted at once, we want to ensure that
			// each relocation is only checked against IL instructions that potentially
			// overlap. this is hard/impossible to do robustly (reloc will not always be
			// at the start of an instruction), but we can at least rule out instructions
			// that start after the candidate reloc ends (as in MIPS delay slots, which this
			// fixes)
			if (instr.address >= relocEnd)
				continue;

			instr.VisitExprs([&](const LowLevelILInstruction& expr) {
				switch (expr.operation)
				{
				case LLIL_CONST:
				case LLIL_CONST_PTR:
					id = expr.exprIndex;
					offset = expr.operands[0];
					size = expr.size;
					count++;
					break;
				default:
					break;
				}
				return true;
			});
			// If there is more than one LLIL_CONST then we don't know which one to set
			// as an external pointer.
			if (count > 1)
				return;
		}
		if (count != 1)
			return;
	}
	else
	{
		for (size_t i = start; i < end; i++)
		{
			auto instr = il.GetInstruction(i);
			instr.VisitExprs([&](const LowLevelILInstruction& expr) {
				if (expr.sourceOperand == operand)
				{
					switch (expr.operation)
					{
					case LLIL_CONST:
					case LLIL_CONST_PTR:
						id = expr.exprIndex;
						offset = expr.operands[0];
						size = expr.size;
						return false;
					default:
						break;
					}
				}
				return true;  // Parse any subexpressions
			});
			if (id != (ExprId)-1)
				break;
		}
	}

	if (id == (ExprId)-1)
	{
		logger->LogWarn("Unable to find const or const_ptr in expresssion @ %08" PRIx64 ":%zu", il.GetCurrentAddress(), start);
		return;
	}
	offset = offset - relocation->GetTarget();
	il.ReplaceExpr(id, il.ExternPointer(size, relocation->GetTarget(), offset));
}


bool Architecture::DefaultLiftFunction(LowLevelILFunction* function, FunctionLifterContext& context)
{
	Ref<BinaryView> data = context.GetView();
	Ref<Logger> logger = context.GetLogger();
	Ref<Platform> platform = context.GetPlatform();
	std::set<ArchAndAddr> noReturnCalls = context.GetNoReturnCalls();
	std::vector<Ref<BasicBlock>> blocks = context.GetBasicBlocks();
	Ref<LifterInstructionData> lifterInstructionData = context.GetLifterInstructionData();
	FastBasicBlockMap<DataBuffer> instrData(blocks);
	std::map<ArchAndAddr, bool> contextualReturns = context.GetContextualReturns();
	std::map<ArchAndAddr, ArchAndAddr> inlinedRemapping = context.GetInlinedRemapping();
	std::optional<pair<ArchAndAddr, ArchAndAddr>> indirectSource;
	std::map<ArchAndAddr, std::set<ArchAndAddr>> userIndirectBranches = context.GetUserIndirectBranches();
	std::map<ArchAndAddr, std::set<ArchAndAddr>> autoIndirectBranches = context.GetAutoIndirectBranches();
	for (auto& i: blocks)
	{
		function->SetCurrentSourceBlock(i);

		auto relocationHandler = i->GetArchitecture()->GetRelocationHandler(data->GetTypeName());
		Ref<Relocation> nextRelocation;
		if (relocationHandler)
			nextRelocation = data->GetNextRelocation(i->GetStart());

		context.PrepareBlockTranslation(function, i->GetArchitecture(), i->GetStart());
		BNLowLevelILLabel* label = function->GetLabelForAddress(i->GetArchitecture(), i->GetStart());
		if (label)
			function->MarkLabel(*label);

		size_t beginInstrCount = function->GetInstructionCount();

		// Generate IL for each instruction in the block
		for (uint64_t addr = i->GetStart(); addr < i->GetEnd();) {
			if (data->AnalysisIsAborted())
				return false;

			ArchAndAddr cur(i->GetArchitecture(), addr);
			function->SetCurrentAddress(i->GetArchitecture(), addr);
			function->ClearIndirectBranches();

			if (auto it = inlinedRemapping.find(cur); it != inlinedRemapping.end())
			{
				indirectSource = *it;
			}
			else
			{
				if (auto brit = userIndirectBranches.find(cur); brit != userIndirectBranches.end())
				{
					const auto& s = brit->second;
					function->SetIndirectBranches(std::vector<ArchAndAddr>(s.begin(), s.end()));
				}
				else if (auto brit = autoIndirectBranches.find(cur); brit != autoIndirectBranches.end())
				{
					const auto& s = brit->second;
					function->SetIndirectBranches(std::vector<ArchAndAddr>(s.begin(), s.end()));
				}
			}

			size_t len = 0;
			const uint8_t* opcode = nullptr;
			if (lifterInstructionData)
			{
				std::span<const uint8_t> bytes = lifterInstructionData->Get(i, addr);
				opcode = bytes.data();
				len = bytes.size();
			}

			if (!opcode)
			{
				// The instruction data has no bytes for this block (a function loaded from the
				// database, a block split after analysis, or an architecture that does not populate
				// it). Read the block from the view instead.
				DataBuffer& buffer = instrData[i];
				if (buffer.GetLength() == 0)
					buffer = data->ReadBuffer(i->GetStart(), i->GetEnd() - i->GetStart());

				uint64_t blockStart = i->GetStart();
				size_t bufferLen = buffer.GetLength();
				if (addr < blockStart || (addr - blockStart) >= bufferLen)
				{
					function->AddInstruction(function->AddExpr(LLIL_UNDEF, 0, 0));
					logger->LogDebug("Instruction data not found, inserted LLIL_UNDEF at %#" PRIx64, addr);
					break;
				}

				size_t bufferOffset = static_cast<size_t>(addr - blockStart);
				len = bufferLen - bufferOffset;
				opcode = (const uint8_t*)buffer.GetDataAt(bufferOffset);
				if (!opcode)
				{
					function->AddInstruction(function->AddExpr(LLIL_UNDEF, 0, 0));
					logger->LogDebug("Instruction data not found, inserted LLIL_UNDEF at %#" PRIx64, addr);
					break;
				}
			}

			size_t instrCountBefore = function->GetInstructionCount();
			bool status = i->GetArchitecture()->GetInstructionLowLevelIL(opcode, addr, len, *function);
			size_t instrCountAfter = function->GetInstructionCount();
			while (nextRelocation && nextRelocation->GetAddress() >= addr && nextRelocation->GetAddress() < addr + len)
			{
				if (data->IsOffsetExternSemantics(nextRelocation->GetTarget()))
				{
					int64_t operand = relocationHandler->GetOperandForExternalRelocation(
						opcode, addr, len, function, nextRelocation);
					if (operand != BN_NOCOERCE_EXTERN_PTR)
					{
						ApplyExternPointerForRelocation(
							operand, *function, instrCountBefore, instrCountAfter, nextRelocation, logger);
					}
				}
				nextRelocation = data->GetNextRelocation(nextRelocation->GetAddress() + 1, i->GetEnd());
			}

			// Conditional Call Support (Part 2)
			// Replace the emitted GOTO with a noreturn expression
			if (((instrCountAfter - instrCountBefore) >= 3)
				&& noReturnCalls.count(ArchAndAddr(i->GetArchitecture(), addr)))
			{
				for (size_t instrIndex = instrCountBefore; instrIndex < (instrCountAfter - 1); instrIndex++)
				{
					if (function->GetInstruction(instrIndex).operation != LLIL_CALL)
						continue;
					LowLevelILInstruction instr = function->GetInstruction(instrIndex + 1);
					if (instr.operation == LLIL_GOTO)
						function->ReplaceExpr(instr.exprIndex, function->AddExpr(LLIL_NORET, 0, 0));
				}
			}

			// A direct call to a retpoline thunk is an indirect call through the thunk's register (see
			// TargetIsRetpolineThunk). Lift it as `call(reg)` here, at the call site, so call-site analysis
			// sees the real target and its arguments. The thunk remains a function and a reference.
			for (size_t instrIndex = instrCountBefore; instrIndex < instrCountAfter; instrIndex++)
			{
				LowLevelILInstruction instr = function->GetInstruction(instrIndex);
				if (instr.operation != LLIL_CALL)
					continue;
				LowLevelILInstruction dest = instr.GetDestExpr<LLIL_CALL>();
				if ((dest.operation != LLIL_CONST_PTR) && (dest.operation != LLIL_CONST))
					continue;
				Ref<Architecture> arch = i->GetArchitecture();
				uint32_t thunkReg;
				if (TargetIsRetpolineThunk(data, arch, dest.GetConstant(), thunkReg))
				{
					size_t addressSize = arch->GetAddressSize();
					instr.Replace(function->Call(function->Register(addressSize, thunkReg, instr), instr));
				}
			}

			// Control transfers that are really something else, recognized from the block's shape after basic
			// block analysis. Lift them as what they do:
			//   * a call to a retpoline setup is `jmp reg` (see CallTargetIsRetpolineSetup);
			//   * a call whose target discards the return address adjusts the stack pointer and jumps to
			//     the target block (see CallTargetDiscardsReturnAddress);
			//   * a tail jump to a plain `ret` (a return thunk) is a return (see BranchTargetIsReturn).
			// Each requires both the block's shape from basic block analysis and a specific target code
			// shape. This restricts the rewrite to those patterns; it does not establish general semantic
			// equivalence with the call.
			bool callLiftedAsJump = false;
			if ((instrCountAfter > instrCountBefore) && ((addr + len) == i->GetEnd()))
			{
				LowLevelILInstruction lastInstr = function->GetInstruction(instrCountAfter - 1);
				if ((lastInstr.operation == LLIL_CALL)
					&& ((lastInstr.GetDestExpr<LLIL_CALL>().operation == LLIL_CONST)
						|| (lastInstr.GetDestExpr<LLIL_CALL>().operation == LLIL_CONST_PTR)))
				{
					Ref<Architecture> arch = i->GetArchitecture();
					uint64_t target = lastInstr.GetDestExpr<LLIL_CALL>().GetConstant();
					bool hasBranchEdge = false;
					for (const auto& edge : i->GetOutgoingEdges())
					{
						if ((edge.type == UnconditionalBranch) && edge.target && (edge.target->GetStart() == target)
							&& (edge.target->GetArchitecture() == arch))
						{
							hasBranchEdge = true;
							break;
						}
					}

					uint32_t retpolineReg;
					if (i->GetOutgoingEdges().empty() && CallTargetIsRetpolineSetup(data, arch, target, retpolineReg))
					{
						// A call to a retpoline setup ended its block with no fallthrough during basic block
						// analysis (see CallTargetIsRetpolineSetup). It is `jmp reg`.
						size_t addressSize = arch->GetAddressSize();
						lastInstr.Replace(
							function->Jump(function->Register(addressSize, retpolineReg, lastInstr), lastInstr));
						callLiftedAsJump = true;
					}
					else if (hasBranchEdge && CallTargetDiscardsReturnAddress(data, arch, target))
					{
						// Lift the call as `push(return address); goto target`: everything the call does
						// except return to its fallthrough. The return address is still written, so code
						// that reads the discarded slot below the stack pointer sees it. The call's effect on
						// the CPU's return stack buffer, which is the point of the idiom, is
						// microarchitectural and not represented in IL.
						size_t addressSize = arch->GetAddressSize();
						lastInstr.Replace(function->Push(addressSize,
							function->ConstPointer(addressSize, addr + len, lastInstr), 0, lastInstr));
						if (BNLowLevelILLabel* targetLabel = function->GetLabelForAddress(arch, target))
							function->AddInstruction(function->Goto(*targetLabel, lastInstr));
						else
							function->AddInstruction(
								function->Jump(function->ConstPointer(addressSize, target, lastInstr), lastInstr));
						instrCountAfter = function->GetInstructionCount();
						callLiftedAsJump = true;
					}
				}
				else if ((lastInstr.operation == LLIL_JUMP) && i->GetOutgoingEdges().empty()
					&& ((lastInstr.GetDestExpr<LLIL_JUMP>().operation == LLIL_CONST)
						|| (lastInstr.GetDestExpr<LLIL_JUMP>().operation == LLIL_CONST_PTR)))
				{
					// A direct jump that basic block analysis left with no edge (a tail call) to a plain `ret`
					// is this function's return (see BranchTargetIsReturn). Lift it as that `ret`.
					//
					// Scope boundary: a jump at the function's entry (a jump-only wrapper such as MSVC's
					// `j__guard_check_icall_nop`) is left as a tail call. Lifting it as `ret` is equally
					// correct, but the wrapper is then inferred `__pure` and its call sites disappear from
					// callers' HLIL, hiding instrumentation such as CFG checks. That is a separate
					// behavior change from restoring returns in function bodies. This is a conservative
					// compatibility boundary, not a semantic distinction: it also skips empty functions.
					Ref<Architecture> arch = i->GetArchitecture();
					uint64_t target = lastInstr.GetDestExpr<LLIL_JUMP>().GetConstant();
					Ref<Function> owner = function->GetFunction();
					bool atEntry = owner && (addr == owner->GetStart()) && (arch == owner->GetArchitecture());
					uint32_t thunkReg;
					if (!atEntry && BranchTargetIsReturn(data, arch, target))
					{
						size_t addressSize = arch->GetAddressSize();
						lastInstr.Replace(
							function->Return(function->Pop(addressSize, 0, lastInstr), lastInstr));
					}
					else if (TargetIsRetpolineThunk(data, arch, target, thunkReg))
					{
						// A tail jump to a retpoline thunk is a tail call through the thunk's register.
						size_t addressSize = arch->GetAddressSize();
						lastInstr.Replace(
							function->TailCall(function->Register(addressSize, thunkReg, lastInstr), lastInstr));
					}
				}
			}

			uint64_t prevAddr = addr;
			addr += len;

			if (!callLiftedAsJump)
				context.CheckForInlinedCall(i, instrCountBefore, instrCountAfter, prevAddr, addr, opcode, len, indirectSource);

			// Indirect branch information informs when to translate non-standard returns into jumps
			if (auto lastInstr = function->GetInstruction(instrCountAfter - 1); (lastInstr.operation == LLIL_RET)
					&& (function->HasIndirectBranches() || !function->GetFunction()->CanReturn().GetValue()))
			{
				auto addressSize = platform->GetAddressSize();
				lastInstr.Replace(function->SetRegister(addressSize, LLIL_TEMP(0), lastInstr.GetDestExpr().exprIndex));
				function->AddInstruction(function->Jump(function->Register(addressSize, LLIL_TEMP(0)), lastInstr));
				//lastInstr.Replace(m_liftedIL->Jump(lastInstr.GetDestExpr().exprIndex, lastInstr));
			}

			if (!status)
			{
				// Invalid instruction, emit undefined IL instruction
				function->AddInstruction(function->AddExpr(LLIL_UNDEF, 0, 0));
				logger->LogDebug("Invalid instruction, inserted LLIL_UNDEF at %#" PRIx64, addr);
				break;
			}
		}

		function->ClearIndirectBranches();

		// Support for contextual function returns. This is mainly used for ARM/Thumb with 'blx lr'. It's most common for this to be treated
		// as a function return, however it can also be a function call. For now this transform is described as follows:
		// 1) Architecture lifts a call instruction as LLIL_CALL with a branch type of FunctionReturn
		// 2) By default, contextualFunctionReturns is used to translate this to a LLIL_RET (conservative)
		// 3) Downstream analysis uses dataflow to validate the return target
		// 4) If the target is not the ReturnAddressValue, then we avoid the translation to a return and leave the instruction as a call
		if (LowLevelILInstruction prevInstr = function->GetInstruction(function->GetInstructionCount() - 1); prevInstr.operation == LLIL_CALL)
		{
			if (auto itr = contextualReturns.find(ArchAndAddr(i->GetArchitecture(), prevInstr.address)); itr != contextualReturns.end() && itr->second)
				prevInstr.Replace(function->Return(prevInstr.GetDestExpr().exprIndex, prevInstr));
		}

		// If basic block does not end in a jump or undefined instruction, add jump to the next block
		size_t endInstrCount = function->GetInstructionCount();
		if (endInstrCount == beginInstrCount)
		{
			// Basic block must have instructions to be valid
			function->AddInstruction(function->AddExpr(LLIL_UNDEF, 0, 0));
			logger->LogDebug(
				"Basic block must have instructions to be valid, inserted LLIL_UNDEF at %#" PRIx64, i->GetStart());
		}
		else if ((i->GetOutgoingEdges().size() == 0) && !i->CanExit() && !i->IsFallThroughToFunction())
		{
			// Basic block does not exit
			function->AddInstruction(function->AddExpr(LLIL_NORET, 0, 0));
		}
		else
		{
			BNLowLevelILLabel* exitLabel = function->GetLabelForAddress(i->GetArchitecture(), i->GetEnd());
			if (exitLabel)
				function->AddInstruction(function->Goto(*exitLabel));
			else
			{
				size_t dest =
					function->AddExpr(LLIL_CONST_PTR, platform->GetAddressSize(), 0, i->GetEnd());
				function->AddInstruction(function->AddExpr(LLIL_JUMP, 0, 0, dest));
			}
		}
	}

	if (function->GetInstructionCount() == 0)
	{
		// If no instructions, make it undefined
		function->AddInstruction(function->AddExpr(LLIL_UNDEF, 0, 0));
		logger->LogDebug("No instructions found, inserted LLIL_UNDEF at %#" PRIx64,
			function->GetFunction()->GetStart());
	}

	function->Finalize();
	return true;
}


void FunctionLifterContext::CheckForInlinedCall(BasicBlock* block, size_t instrCountBefore, size_t instrCountAfter,
	uint64_t prevAddr, uint64_t addr, const uint8_t* opcode, size_t len,
	std::optional<pair<ArchAndAddr, ArchAndAddr>> indirectSource)
{
	// Check for direct inlined calls
	// TODO: Handle indirect calls where the address is constant
	if (instrCountAfter > instrCountBefore)
	{
		LowLevelILInstruction lastInstr = m_function->GetInstruction(instrCountAfter - 1);
		if ((lastInstr.operation == LLIL_CALL || lastInstr.operation == LLIL_JUMP)
			&& (lastInstr.GetDestExpr().operation == LLIL_CONST || lastInstr.GetDestExpr().operation == LLIL_CONST_PTR))
		{
			InstructionInfo info;
			if (!block->GetArchitecture()->GetInstructionInfo(opcode, prevAddr, len, info))
				return;

			uint64_t target = lastInstr.GetDestExpr().GetConstant();
			Ref<Platform> platform =
				info.archTransitionByTargetAddr ? m_platform->GetAssociatedPlatformByAddress(target) : m_platform;
			if (!platform)
				return;

			// Avoid inline recursion
			if (m_inlinedCalls.count(target) != 0)
				return;

			Ref<Function> targetFunc = m_view->GetAnalysisFunction(platform, target);
			if (!targetFunc)
				return;

			auto inlineDuringAnalysis = targetFunc->GetInlinedDuringAnalysis().GetValue();
			if (inlineDuringAnalysis == DoNotInlineCall)
				return;

			// Must not be a conditional call.
			// TODO: Expand support to allow these.
			bool hasBranches = false;
			for (size_t instrIndex = instrCountBefore; instrIndex < instrCountAfter - 1; instrIndex++)
			{
				LowLevelILInstruction instr = m_function->GetInstruction(instrIndex);
				if (instr.operation == LLIL_IF || instr.operation == LLIL_GOTO)
				{
					hasBranches = true;
					break;
				}
			}
			if (hasBranches)
				return;

			// Get lifted IL for the target function
			m_inlinedCalls.insert(target);
			Ref<LowLevelILFunction> targetIL = GetForeignFunctionLiftedIL(targetFunc);
			m_inlinedCalls.erase(target);
			if (!targetIL)
			{
				// Lifting of inlined function failed, do not inline
				return;
			}

			// Replace call with a goto to the inlined code
			LowLevelILLabel start, end;
			m_function->MarkLabel(start);
			m_function->ReplaceExpr(lastInstr.exprIndex, m_function->Goto(start, lastInstr));

			set<uint32_t> returnAddressRegisters;
			for (size_t instrIndex = instrCountBefore; instrIndex < instrCountAfter - 1; instrIndex++)
			{
				LowLevelILInstruction instr = m_function->GetInstruction(instrIndex);
				if (instr.operation != LLIL_SET_REG)
					continue;

				// Call-like jumps may store the fallthrough address in any register, such as RISC-V jal t0.
				if (ConstantCompare(instr.GetSourceExpr<LLIL_SET_REG>(), addr))
					returnAddressRegisters.insert(instr.GetDestRegister<LLIL_SET_REG>());
			}
			bool hasCallSemantics = lastInstr.operation == LLIL_CALL
				|| (lastInstr.operation == LLIL_JUMP && !returnAddressRegisters.empty());

			// Copy the inlined code from the target function
			Ref<Architecture> callArch = block->GetArchitecture();
			auto blocks = PrepareToCopyForeignFunction(targetIL);
			auto unresolvedIndirectBranches = targetFunc->GetUnresolvedIndirectBranches();
			auto sourceLocation = inlineDuringAnalysis == InlineUsingCallAddress ? ILSourceLocation(lastInstr) : ILSourceLocation();
			set<uint32_t> unmodifiedReturnAddressRegisters = returnAddressRegisters;
			bool calleeReturnsThroughCallerReturnAddressRegister = false;
			for (auto& block : blocks)
			{
				for (size_t instrIndex = block->GetStart(); instrIndex < block->GetEnd(); instrIndex++)
				{
					// If the callee overwrites a caller-set return register, later jumps through it are not returns.
					RemoveWrittenReturnAddressRegisters(targetIL->GetInstruction(instrIndex), unmodifiedReturnAddressRegisters);
				}
			}
			for (auto& block : blocks)
			{
				for (size_t instrIndex = block->GetStart(); instrIndex < block->GetEnd(); instrIndex++)
				{
					// A callee ending in jr t0/ret t0 already returns through the caller's chosen link register.
					if (IsReturnAddressRegisterJumpOrReturn(
						targetIL->GetInstruction(instrIndex), unmodifiedReturnAddressRegisters))
						calleeReturnsThroughCallerReturnAddressRegister = true;
				}
			}

			if (hasCallSemantics && !calleeReturnsThroughCallerReturnAddressRegister)
			{
				// Set up return address according to the architecture
				uint32_t linkReg = m_platform->GetArchitecture()->GetLinkRegister();
				if (linkReg == BN_INVALID_REGISTER)
				{
					// No link register, push return address onto stack
					// XXX: hey, this is one of the things making bad datavars inside functions, look into this
					size_t addrSize = m_platform->GetAddressSize();
					ExprId pushExpr =
						m_function->Push(addrSize, m_function->ConstPointer(addrSize, addr, lastInstr), 0, lastInstr);
					m_function->SetExprAttributes(pushExpr, ILAllowDeadStoreElimination);
					m_function->AddInstruction(pushExpr);
				}
				else
				{
					// Set link register to return address
					BNRegisterInfo regInfo = m_platform->GetArchitecture()->GetRegisterInfo(linkReg);

					uint64_t addrToSet = addr;
					const auto& archName = block->GetArchitecture()->GetName();
					if ((archName == "thumb2") || (archName == "thumb2eb"))
						addrToSet |= 1;

					ExprId linkExpr = m_function->SetRegister(
						regInfo.size, linkReg, m_function->ConstPointer(regInfo.size, addrToSet, lastInstr), 0, lastInstr);
					m_function->SetExprAttributes(linkExpr, ILAllowDeadStoreElimination);
					m_function->AddInstruction(linkExpr);
				}
			}
			for (auto& block : blocks)
			{
				m_function->PrepareToCopyBlock(block);
				for (size_t instrIndex = block->GetStart(); instrIndex < block->GetEnd(); instrIndex++)
				{
					LowLevelILInstruction instr = targetIL->GetInstruction(instrIndex);
					ArchAndAddr loc(block->GetArchitecture(), instr.address);

					if (hasCallSemantics && instr.operation == LLIL_RET)
					{
						// If the instruction is a return, emit the computation of the target
						// location (it may affect the stack pointer) but go directly to the
						// return label instead of emitting a return instruction.
						// TODO: Handle architectures that don't use LLIL_RET and functions
						// that jump to the return address in nonstandard ways
						//m_liftedIL->AddInstruction(m_liftedIL->Jump(instr.GetDestExpr<LLIL_RET>().CopyTo(m_liftedIL), instr));
						m_function->AddInstruction(instr.GetDestExpr<LLIL_RET>().CopyTo(m_function, sourceLocation));
						m_function->AddInstruction(m_function->Goto(end, sourceLocation));
					}
					else if (hasCallSemantics && instr.operation == LLIL_JUMP
						&& (block->GetArchitecture() == callArch)
						&& (ConstantCompare(instr.GetDestExpr<LLIL_JUMP>(), addr)
							|| IsReturnAddressRegisterExpr(instr.GetDestExpr<LLIL_JUMP>(),
								unmodifiedReturnAddressRegisters)))
					{
						// Convert jumps back to fallthrough, including jr t0-style returns, into the inline continuation.
						m_function->AddInstruction(m_function->Goto(end, sourceLocation));
					}
					else if (hasCallSemantics && instr.operation == LLIL_JUMP
						&& block->GetOutgoingEdges().empty() && (unresolvedIndirectBranches.count(loc) == 0))
					{
						// Jump without outgoing edges in the graph, and it is not marked as having
						// unresolved branches, and this is the end of the function. This implies
						// that this is a tail call. Copy tail calls as a call followed by a goto to
						// the end of the inlined section. If the architecture places the return
						// address on the stack, ensure to pop it off before emitting the call, as
						// this implicitly places a return address onto the stack. We do not need
						// to worry about nested inlining here because that is already resolved at
						// this point.
						uint32_t linkReg = m_platform->GetArchitecture()->GetLinkRegister();
						if (linkReg == BN_INVALID_REGISTER)
						{
							size_t addrSize = m_platform->GetAddressSize();
							m_function->AddInstruction(m_function->Pop(addrSize, 0, sourceLocation));
						}
						m_function->AddInstruction(
							m_function->Call(instr.GetDestExpr<LLIL_JUMP>().CopyTo(m_function), sourceLocation));
						m_function->AddInstruction(m_function->Goto(end, sourceLocation));
					}
					else
					{
						if (indirectSource.has_value() && indirectSource->second == loc)
						{
							ArchAndAddr cur(indirectSource->first);
							if (auto brit = m_userIndirectBranches.find(cur); brit != m_userIndirectBranches.end())
							{
								const auto& s = brit->second;
								m_function->SetIndirectBranches(std::vector<ArchAndAddr>(s.begin(), s.end()));
							}
							else if (auto brit = m_autoIndirectBranches.find(cur); brit != m_autoIndirectBranches.end())
							{
								const auto& s = brit->second;
								m_function->SetIndirectBranches(std::vector<ArchAndAddr>(s.begin(), s.end()));
							}

							m_function->SetCurrentAddress(loc.arch, loc.address);
						}

						// Other instructions are copied directly
						m_function->AddInstruction(instr.CopyTo(m_function, sourceLocation));
					}
				}
			}

			// Mark end of inlined code, execution will resume at the instruction following the call
			m_function->MarkLabel(end);
			*m_containsInlinedFunctions = true;
		}
	}
}


bool Architecture::DefaultLiftFunctionCallback(BNLowLevelILFunction* function, BNFunctionLifterContext* context)
{
	Ref func(new LowLevelILFunction(BNNewLowLevelILFunctionReference(function)));
	FunctionLifterContext flc(func, context);
	return DefaultLiftFunction(func, flc);
}
