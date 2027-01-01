#include <inttypes.h>
#include "il.h"
#include "floatcompare.h"
#include "lowlevelilinstruction.h"
#include "arch_x86_common_architecture.h"

using namespace BinaryNinja;
using namespace std;


static xed_reg_enum_t GetStackPointer(const size_t addrSize)
{
	switch (addrSize)
	{
	case 2:
		return XED_REG_SP;
	case 4:
		return XED_REG_ESP;
	default:
		return XED_REG_RSP;
	}
}


static xed_reg_enum_t GetFramePointer(const size_t addrSize)
{
	switch (addrSize)
	{
	case 2:
		return XED_REG_BP;
	case 4:
		return XED_REG_EBP;
	default:
		return XED_REG_RBP;
	}
}


static xed_reg_enum_t GetCountRegister(const size_t addrSize)
{
	switch (addrSize)
	{
	case 2:
		return XED_REG_CX;
	case 4:
		return XED_REG_ECX;
	default:
		return XED_REG_RCX;
	}
}


static uint64_t GetRotateCarryEffectiveCount(size_t opSize, uint64_t maskedCount)
{
	switch (opSize)
	{
	case 1:
		return maskedCount % 9;
	case 2:
		return maskedCount % 17;
	default:
		return maskedCount;
	}
}


static ExprId GetRotateCarryEffectiveCount(LowLevelILFunction& il, size_t opSize, size_t countSize, ExprId maskedCount)
{
	switch (opSize)
	{
	case 1:
		return il.ModUnsigned(countSize, maskedCount, il.Const(countSize, 9));
	case 2:
		return il.ModUnsigned(countSize, maskedCount, il.Const(countSize, 17));
	default:
		return maskedCount;
	}
}

// Address size for the memory operands and string-instruction registers of this instruction: the effective address
// width, which an 0x67 prefix makes differ from the machine mode (32 in 64-bit mode, 16 in 32-bit mode).
static size_t GetEffectiveAddressSize(const xed_decoded_inst_t* xedd)
{
	return xed_operand_values_get_effective_address_width(xed_decoded_inst_operands_const(xedd)) / 8;
}


static xed_reg_enum_t GetSourceIndexRegister(const size_t addrSize)
{
	switch (addrSize)
	{
	case 2:
		return XED_REG_SI;
	case 4:
		return XED_REG_ESI;
	default:
		return XED_REG_RSI;
	}
}


static xed_reg_enum_t GetDestinationIndexRegister(const size_t addrSize)
{
	switch (addrSize)
	{
	case 2:
		return XED_REG_DI;
	case 4:
		return XED_REG_EDI;
	default:
		return XED_REG_RDI;
	}
}


// The address held in a string-instruction index register, as a machine-width pointer: computed at the effective
// address width, then zero-extended when that is narrower than the machine mode.
static ExprId StringAddress(LowLevelILFunction& il, const xed_decoded_inst_t* xedd, uint32_t reg)
{
	const size_t modeSize = xed_decoded_inst_get_machine_mode_bits(xedd) / 8;
	const size_t addrSize = GetEffectiveAddressSize(xedd);
	ExprId value = il.Register(addrSize, reg);
	return addrSize < modeSize ? il.ZeroExtend(modeSize, value) : value;
}

//TODO handle imms for MPX args
// For most instructions, instruction_index == operand_index, but some instructions (floating point, some others) have an implicit first operand (st0), so we have to remap things a bit
// Instruction index represents the 'nth' argument/opcode in the instruction, whereas the operand index is index that XED holds that operand in the instruction
static size_t GetILOperandMemoryAddress(LowLevelILFunction& il, const xed_decoded_inst_t* xedd, const uint64_t addr, const size_t instruction_index, const size_t operand_index)
{
	const xed_inst_t*             xi = xed_decoded_inst_inst(xedd);
	const xed_operand_t*          op = xed_inst_operand(xi, (unsigned)operand_index);
	const xed_operand_values_t*   ov = xed_decoded_inst_operands_const(xedd);
	const xed_operand_enum_t op_name = xed_operand_name(op);
	size_t                    offset = BN_INVALID_EXPR;
	const size_t            modeSize = xed_decoded_inst_get_machine_mode_bits(xedd) / 8;
	// The effective address is computed at the effective address width (0x67 narrows it) and, except for AGEN
	// (lea and friends, whose callers convert it to the destination width), zero-extended to the machine width
	// before a segment base is added.
	const size_t            addrSize = GetEffectiveAddressSize(xedd);
	const bool             extendAddr = (addrSize < modeSize) && (op_name != XED_OPERAND_AGEN);
	const uint64_t          addrMask = (addrSize >= 8) ? ~0ULL : ((1ULL << (addrSize * 8)) - 1);

	switch(op_name)
	{
	case XED_OPERAND_AGEN:
 	case XED_OPERAND_MEM0:
	{
		const int64_t disp = xed_decoded_inst_get_memory_displacement(xedd, 0);

		//  [reg] if reg != instruction_pointer
		const xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
		if ((base != XED_REG_INVALID) && !((base == XED_REG_RIP) || (base == XED_REG_EIP) || (base == XED_REG_IP)))
		{
			offset = il.Register(addrSize, base);
		}
		else if ((base == XED_REG_RIP) || (base == XED_REG_EIP) || (base == XED_REG_IP))  // Resolve RIP to a constant
		{
			const size_t ptrSize = extendAddr ? modeSize : addrSize;
			if (xed_operand_values_has_memory_displacement(ov) && (disp != 0))
				return il.Operand(instruction_index, il.ConstPointer(ptrSize, (disp + addr + xed_decoded_inst_get_length(xedd)) & addrMask));
			else
				return il.Operand(instruction_index, il.ConstPointer(ptrSize, (addr + xed_decoded_inst_get_length(xedd)) & addrMask));
		}

		//  [...+reg] or [...+reg*const] or [reg*const]
		const xed_reg_enum_t index = xed_decoded_inst_get_index_reg(xedd, 0);
		bool constIsPointer = false;
		if (index != XED_REG_INVALID)
			if (!xed_decoded_inst_get_attribute(xedd, XED_ATTRIBUTE_INDEX_REG_IS_POINTER)) // MPX...TODO (extra registers)
			{
				const unsigned int scale = xed_decoded_inst_get_scale(xedd, 0);
				if (scale != 1)
				{
					unsigned short shift = 0;
					if (scale == 2)
						shift = 1;
					else if (scale == 4)
						shift = 2;
					else if (scale == 8)
						shift = 3;
					if (offset != BN_INVALID_EXPR)
						offset = il.Add(addrSize,
									offset,
									il.ShiftLeft(addrSize,
										il.Register(addrSize, index),
										il.Const(1, shift)));
					else
					{
						// case for [...+reg*const] so we know that the const must be a pointer
						constIsPointer = true;
						offset = il.ShiftLeft(addrSize,
									il.Register(addrSize, index),
									il.Const(1, shift));
					}
				}
				else
					if (offset != BN_INVALID_EXPR)
						offset = il.Add(addrSize,
									offset,
									il.Register(addrSize, index));
					else
						offset = il.Register(addrSize, index);
			}

		//  The [...+const] bit or just [const]
		bool isJmpClass = (XED_ICLASS_JMP == xed_decoded_inst_get_iclass(xedd)) || constIsPointer;
		if (xed_operand_values_has_memory_displacement(xed_decoded_inst_operands_const(xedd)) && (disp != 0))
		{
			if (offset != BN_INVALID_EXPR)
				offset = il.Add(addrSize, offset, isJmpClass ? il.ConstPointer(addrSize, disp) : il.Const(addrSize, disp));
			else
				offset = isJmpClass ? il.ConstPointer(addrSize, disp) : il.Const(addrSize, disp);
		}
		else if (xed_operand_values_has_memory_displacement(xed_decoded_inst_operands_const(xedd)) && (disp == 0) && (offset == BN_INVALID_EXPR))
		{
			offset = isJmpClass ? il.ConstPointer(addrSize, disp) : il.Const(addrSize, disp);
		}

		if (extendAddr && offset != BN_INVALID_EXPR)
			offset = il.ZeroExtend(modeSize, offset);

		// If there's a non-default segment in use
		xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(xedd, 0);
		if (seg != XED_REG_INVALID && !xed_operand_values_using_default_segment(ov, 0))
		{
			// Remap FS/GS to FSbase/GSbase respectively
			if (seg == XED_REG_FS)
				seg = XED_REG_FSBASE;
			else if (seg == XED_REG_GS)
				seg = XED_REG_GSBASE;

			const size_t segSize = extendAddr ? modeSize : addrSize;
			if (offset == BN_INVALID_EXPR)  // The only logical path that brings us here with an invalid offset is a disp of 0
				offset = il.Register(segSize, seg);
			else
				offset = il.Add(segSize, il.Register(segSize, seg), offset);
		}

		break;
	}

	case XED_OPERAND_MEM1:
	{
		const xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 1);
		if (base != XED_REG_INVALID)
		{
			if ((base == XED_REG_RIP) || (base == XED_REG_EIP) || (base == XED_REG_IP))
				offset = il.ConstPointer(extendAddr ? modeSize : addrSize, addr & addrMask);
			else
			{
				offset = il.Register(addrSize, base);
				if (extendAddr)
					offset = il.ZeroExtend(modeSize, offset);
			}
		}

		xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(xedd, 1);
		if (seg != XED_REG_INVALID && !xed_operand_values_using_default_segment(ov, 1))
		{
			if (seg == XED_REG_FS)
				seg = XED_REG_FSBASE;
			else if (seg == XED_REG_GS)
				seg = XED_REG_GSBASE;

			const size_t segSize = extendAddr ? modeSize : addrSize;
			offset = il.Add(segSize,
					 	il.Register(segSize, seg),
						offset);
		}
		break;
	}

	default:
		LogError("%s not implemented in GetILOperandMemoryAddress at address 0x%" PRIx64 ".", xed_operand_enum_t2str(op_name), addr);
	}

	return il.Operand(instruction_index, offset);
}


// For most instructions, instruction_index == operand_index, but some instructions (floating point, some others) have an implicit first operand (st0), so we have to remap things a bit
// Instruction index represents the 'nth' argument/opcode in the instruction, whereas the operand index is index that XED holds that operand in the instruction
static size_t ReadILOperand(LowLevelILFunction& il, const xed_decoded_inst_t* const xedd,
							const size_t addr, const size_t instruction_index,
							const size_t operand_index, size_t sizeToRead = 0)
{
	if (sizeToRead == 0)
		sizeToRead = xed_decoded_inst_operand_length_bits(xedd, (unsigned)operand_index) / 8;
	const unsigned int immediateSize = xed_decoded_inst_get_operand_width(xedd) / 8;
	const int64_t              relbr = xed_decoded_inst_get_branch_displacement(xedd) + addr + xed_decoded_inst_get_length(xedd);
	const int64_t              absbr = xed_decoded_inst_get_branch_displacement(xedd);
	const xed_operand_enum_t op_name = xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(xedd), (unsigned)operand_index));
	const auto                  reg1 = xed_decoded_inst_get_reg(xedd, op_name);
	const size_t            addrSize = xed_decoded_inst_get_machine_mode_bits(xedd) / 8;

	// Register cases
	if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
	{
		if ((reg1 == XED_REG_RIP) || (reg1 == XED_REG_EIP) || (reg1 == XED_REG_IP))
			return il.Operand(instruction_index, il.ConstPointer(sizeToRead, addr));
		return il.Operand(instruction_index, il.Register(sizeToRead, (uint32_t)reg1));
	}

	switch (op_name)
	{
	// Immediates:
	case XED_OPERAND_IMM0:
		if (xed_decoded_inst_get_immediate_is_signed(xedd))
			return il.Operand(instruction_index, il.Const(immediateSize, xed_decoded_inst_get_signed_immediate(xedd)));
		else
			return il.Operand(instruction_index, il.Const(immediateSize, xed_decoded_inst_get_unsigned_immediate(xedd)));

	// Second Immdiate Value
	case XED_OPERAND_IMM1:
		return il.Operand(instruction_index, il.Const(1, xed_decoded_inst_get_second_immediate(xedd)));

	// Immediate Address Value
	case XED_OPERAND_PTR:
	case XED_OPERAND_RELBR:
		return il.Operand(instruction_index, il.ConstPointer(addrSize, relbr));
	case XED_OPERAND_ABSBR:
		return il.Operand(instruction_index, il.ConstPointer(addrSize, absbr));

	// Memory Acesses
	case XED_OPERAND_AGEN:
	case XED_OPERAND_MEM0:
	case XED_OPERAND_MEM1:
		return il.Operand(instruction_index, il.Load(sizeToRead, GetILOperandMemoryAddress(il, xedd, addr, instruction_index, operand_index)));

	// Not implimented or error
	default:
		return il.Undefined();
	}
}


// For most instructions, instruction_index == operand_index, but some instructions (floating point, some others) have an implicit first operand (st0), so we have to remap things a bit
// Instruction index represents the 'nth' argument/opcode in the instruction, whereas the operand index is index that XED holds that operand in the instruction
static size_t ReadFloatILOperand(LowLevelILFunction& il, const xed_decoded_inst_t* xedd, const size_t addr, const size_t instruction_index, const size_t operand_index, size_t opLen = 10)
{
	const unsigned int   operandSize = xed_decoded_inst_operand_length_bits(xedd, (unsigned)operand_index) / 8;
	const xed_operand_enum_t op_name = xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(xedd), (unsigned)operand_index));

	// Register cases
	if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
		return il.Operand(instruction_index, il.Register(operandSize, (uint32_t)xed_decoded_inst_get_reg(xedd, op_name)));

	switch (op_name)
	{
	// Immediates
	case XED_OPERAND_IMM0:
	case XED_OPERAND_PTR:
	case XED_OPERAND_ABSBR:
	case XED_OPERAND_RELBR:
		if (xed_decoded_inst_get_immediate_is_signed(xedd))
			return il.Operand(instruction_index, il.FloatConvert(opLen, il.FloatConstRaw(operandSize, xed_decoded_inst_get_signed_immediate(xedd))));
		else
			return il.Operand(instruction_index, il.FloatConvert(opLen, il.FloatConstRaw(operandSize, xed_decoded_inst_get_unsigned_immediate(xedd))));
	case XED_OPERAND_IMM1:
		return il.Operand(instruction_index, il.FloatConvert(opLen, il.FloatConstRaw(operandSize, xed_decoded_inst_get_second_immediate(xedd))));

	// Memory Acesses
	case XED_OPERAND_AGEN:
	case XED_OPERAND_MEM0:
	case XED_OPERAND_MEM1:  // In what case would the memory address size be 10?? (floating point ops?)
		if (operandSize != opLen)
			return il.Operand(instruction_index, il.FloatConvert(opLen, il.Load(operandSize, GetILOperandMemoryAddress(il, xedd, addr, instruction_index, operand_index))));
		return il.Operand(instruction_index, il.Load(opLen, GetILOperandMemoryAddress(il, xedd, addr, instruction_index, operand_index)));

	default:
		return il.Undefined();
	}
}


// For most instructions, instruction_index == operand_index, but some instructions (floating point, some others) have an implicit first operand (st0), so we have to remap things a bit
// Instruction index represents the 'nth' argument/opcode in the instruction, whereas the operand index is index that XED holds that operand in the instruction
static size_t WriteILOperand(LowLevelILFunction& il, const xed_decoded_inst_t* const xedd, const size_t addr,
							const size_t instruction_index, const size_t operand_index,
							const size_t value, size_t sizeToWrite = 0)
{
	// sizeToWrite allows one to specify a part of the operand to write
	// other than the whole
	// this solves some of the problems we have; but not all
	// we still need the ability to read and write a slice of the operand
	if (sizeToWrite == 0)
		sizeToWrite = xed_decoded_inst_operand_length(xedd, operand_index);

	const xed_operand_enum_t op_name = xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(xedd), operand_index));

	// Register cases
	if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
		return il.Operand(instruction_index, il.SetRegister(sizeToWrite, xed_decoded_inst_get_reg(xedd, op_name), value));

	switch (op_name)
	{
	// Memory Accesses
	case XED_OPERAND_AGEN:
	case XED_OPERAND_MEM0:
	case XED_OPERAND_MEM1:
		return il.Operand(instruction_index, il.Store(sizeToWrite, GetILOperandMemoryAddress(il, xedd, addr, instruction_index, operand_index), value));

	default:
		return il.Undefined();
	}
}


static void ConditionalJump(Architecture* arch, LowLevelILFunction& il, size_t cond, size_t addrSize, uint64_t t, uint64_t f)
{
	BNLowLevelILLabel* trueLabel = il.GetLabelForAddress(arch, t);
	BNLowLevelILLabel* falseLabel = il.GetLabelForAddress(arch, f);

	if (trueLabel && falseLabel)
	{
		il.AddInstruction(il.If(cond, *trueLabel, *falseLabel));
		return;
	}

	LowLevelILLabel trueCode, falseCode;

	if (trueLabel)
	{
		il.AddInstruction(il.If(cond, *trueLabel, falseCode));
		il.MarkLabel(falseCode);
		il.AddInstruction(il.Jump(il.ConstPointer(addrSize, f)));
		return;
	}

	if (falseLabel)
	{
		il.AddInstruction(il.If(cond, trueCode, *falseLabel));
		il.MarkLabel(trueCode);
		il.AddInstruction(il.Jump(il.ConstPointer(addrSize, t)));
		return;
	}

	il.AddInstruction(il.If(cond, trueCode, falseCode));
	il.MarkLabel(trueCode);
	il.AddInstruction(il.Jump(il.ConstPointer(addrSize, t)));
	il.MarkLabel(falseCode);
	il.AddInstruction(il.Jump(il.ConstPointer(addrSize, f)));
}


static void DirFlagIf(LowLevelILFunction& il,
	std::function<void()> addPreTestIl,
	std::function<void()> addDirFlagSetIl,
	std::function<void()> addDirFlagClearIl)
{
	LowLevelILLabel dirFlagSet, dirFlagClear, dirFlagDone;

	addPreTestIl();

	il.AddInstruction(il.If(il.Flag(IL_FLAG_D), dirFlagSet, dirFlagClear));
	il.MarkLabel(dirFlagSet);

	addDirFlagSetIl();

	il.AddInstruction(il.Goto(dirFlagDone));
	il.MarkLabel(dirFlagClear);

	addDirFlagClearIl();

	il.AddInstruction(il.Goto(dirFlagDone));
	il.MarkLabel(dirFlagDone);
}


static void Repeat(
	const xed_decoded_inst_t* const xedd,
	LowLevelILFunction& il,
	std::function<void ()> addil)
{
	// The repeat count is CX, ECX or RCX by the effective address width (0x67 narrows it), not the machine mode.
	const size_t addrSize = GetEffectiveAddressSize(xedd);
	LowLevelILLabel trueLabel, falseLabel, doneLabel;
	const xed_operand_values_t* const ov = xed_decoded_inst_operands_const(xedd);

	if (xed_operand_values_has_real_rep(ov))
	{
		il.AddInstruction(il.Goto(trueLabel));
		il.MarkLabel(trueLabel);
		il.AddInstruction(il.If(
			il.CompareNotEqual(addrSize,
				il.Register(addrSize, GetCountRegister(addrSize)),
				il.Const(addrSize, 0)), falseLabel, doneLabel));
		il.MarkLabel(falseLabel);
	}

	addil();

	if (xed_operand_values_has_real_rep(ov))
	{
		il.AddInstruction(
			il.SetRegister(addrSize,
				GetCountRegister(addrSize),
				il.Sub(addrSize,
					il.Register(addrSize, GetCountRegister(addrSize)),
					il.Const(addrSize, 1))));

		const xed_iclass_enum_t xeddiClass = xed_decoded_inst_get_iclass(xedd);
		if (xed_operand_values_has_repne_prefix(ov))
			il.AddInstruction(il.If(il.FlagCondition(LLFC_NE), trueLabel, doneLabel));
		else if (xed_repe_map(xed_norep_map(xeddiClass)) == xeddiClass)
			il.AddInstruction(il.If(il.FlagCondition(LLFC_E), trueLabel, doneLabel));
		else
			il.AddInstruction(il.Goto(trueLabel));
		il.MarkLabel(doneLabel);
	}
}


static void CMovFlagCond(const int64_t addr, const xed_decoded_inst_t* xedd, LowLevelILFunction& il, BNLowLevelILFlagCondition flag)
{
	bool isCondFault = false;
	bool isNdd = xed_decoded_inst_get_attribute(xedd, XED_ATTRIBUTE_APX_NDD);

	switch (xed_decoded_inst_get_iclass(xedd))
	{
		case XED_ICLASS_CFCMOVB:
		case XED_ICLASS_CFCMOVBE:
		case XED_ICLASS_CFCMOVL:
		case XED_ICLASS_CFCMOVLE:
		case XED_ICLASS_CFCMOVNB:
		case XED_ICLASS_CFCMOVNBE:
		case XED_ICLASS_CFCMOVNL:
		case XED_ICLASS_CFCMOVNLE:
		case XED_ICLASS_CFCMOVNO:
		case XED_ICLASS_CFCMOVNP:
		case XED_ICLASS_CFCMOVNS:
		case XED_ICLASS_CFCMOVNZ:
		case XED_ICLASS_CFCMOVO:
		case XED_ICLASS_CFCMOVP:
		case XED_ICLASS_CFCMOVS:
		case XED_ICLASS_CFCMOVZ:
			isCondFault = true;
		default:
			break;
	}

	LowLevelILLabel trueLabel, falseLabel, doneLabel;

	il.AddInstruction(
		il.If(
			il.FlagCondition(flag),
		trueLabel, falseLabel));

	il.MarkLabel(trueLabel);

	il.AddInstruction(
		WriteILOperand(il, xedd, addr, 0, 0,
			ReadILOperand(il, xedd, addr, 1, 1)));

	il.AddInstruction(il.Goto(doneLabel));

	il.MarkLabel(falseLabel);

	if (isNdd)
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 2, 2)));
	}
	else if (isCondFault)
	{
		const xed_operand_enum_t op_name = xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(xedd), 0));

		// Register cases
		if (xed_operand_is_register(op_name))
		{
			size_t addrSize = xed_decoded_inst_get_machine_mode_bits(xedd) / 8;
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Const(addrSize, 0)));
		}
		else
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					ReadILOperand(il, xedd, addr, 1, 1)));
		}
	}
	else if ((xed_decoded_inst_get_machine_mode_bits(xedd) == 64) &&
		(xed_decoded_inst_operand_length_bits(xedd, 0) == 32))
	{
		// A 32-bit cmov always writes its destination in 64-bit mode, clearing the upper half
		// even when the condition is false
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 0, 0)));
	}

	il.MarkLabel(doneLabel);
}


static void CMovFlagGroup(const int64_t addr, const xed_decoded_inst_t* xedd, LowLevelILFunction& il, uint32_t flag)
{
	bool isCondFault = false;
	bool isNdd = xed_decoded_inst_get_attribute(xedd, XED_ATTRIBUTE_APX_NDD);

	switch (xed_decoded_inst_get_iclass(xedd))
	{
		case XED_ICLASS_CFCMOVB:
		case XED_ICLASS_CFCMOVBE:
		case XED_ICLASS_CFCMOVL:
		case XED_ICLASS_CFCMOVLE:
		case XED_ICLASS_CFCMOVNB:
		case XED_ICLASS_CFCMOVNBE:
		case XED_ICLASS_CFCMOVNL:
		case XED_ICLASS_CFCMOVNLE:
		case XED_ICLASS_CFCMOVNO:
		case XED_ICLASS_CFCMOVNP:
		case XED_ICLASS_CFCMOVNS:
		case XED_ICLASS_CFCMOVNZ:
		case XED_ICLASS_CFCMOVO:
		case XED_ICLASS_CFCMOVP:
		case XED_ICLASS_CFCMOVS:
		case XED_ICLASS_CFCMOVZ:
			isCondFault = true;
		default:
			break;
	}

	LowLevelILLabel trueLabel, falseLabel, doneLabel;

	il.AddInstruction(
		il.If(
			il.FlagGroup(flag),
			trueLabel, falseLabel
		)
	);

	il.MarkLabel(trueLabel);

	il.AddInstruction(
		WriteILOperand(il, xedd, addr, 0, 0,
			ReadILOperand(il, xedd, addr, 1, 1)));

	il.AddInstruction(il.Goto(doneLabel));

	il.MarkLabel(falseLabel);

	if (isNdd)
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 2, 2)));
	}
	else if (isCondFault)
	{
		const xed_operand_enum_t op_name = xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(xedd), 0));

		if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
		{
			size_t addrSize = xed_decoded_inst_get_machine_mode_bits(xedd) / 8;
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Const(addrSize, 0)));
		}
		else
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					ReadILOperand(il, xedd, addr, 1, 1)));
		}
	}
	else if ((xed_decoded_inst_get_machine_mode_bits(xedd) == 64) &&
		(xed_decoded_inst_operand_length_bits(xedd, 0) == 32))
	{
		// A 32-bit cmov always writes its destination in 64-bit mode, clearing the upper half
		// even when the condition is false
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 0, 0)));
	}

	il.MarkLabel(doneLabel);
}

static void AssignEvexDfv(const xed_decoded_inst_t* xedd, LowLevelILFunction& il)
{
	xed_flag_dfv_t defaultFlagValues;
	if (!xed_flag_dfv_get_default_flags_values(
		xed_decoded_inst_get_dfv_reg(xedd), &defaultFlagValues))
	{
		// TODO: better error handling
		il.AddInstruction(il.Undefined());
		return;
	}

	il.AddInstruction(
		il.SetFlag(IL_FLAG_O,
			il.Const(1, defaultFlagValues.s.of)));
	il.AddInstruction(
		il.SetFlag(IL_FLAG_S,
			il.Const(1, defaultFlagValues.s.sf)));
	il.AddInstruction(
		il.SetFlag(IL_FLAG_Z,
			il.Const(1, defaultFlagValues.s.zf)));
	il.AddInstruction(
		il.SetFlag(IL_FLAG_C,
			il.Const(1, defaultFlagValues.s.cf)));
	il.AddInstruction(
		il.SetFlag(IL_FLAG_P,
			il.Const(1, 0)));
	il.AddInstruction(
		il.SetFlag(IL_FLAG_A,
			il.Const(1, 0)));
}


static void ConditionalCmp(const int64_t addr, const xed_decoded_inst_t* xedd, LowLevelILFunction& il, uint32_t size, ExprId cond)
{
	LowLevelILLabel trueLabel, falseLabel, doneLabel;

	il.AddInstruction(
		il.If(
			cond,
			trueLabel, falseLabel
		)
	);

	il.MarkLabel(trueLabel);

	il.AddInstruction(
		il.Sub(size,
			ReadILOperand(il, xedd, addr, 0, 0),
			ReadILOperand(il, xedd, addr, 1, 1),
		IL_FLAGWRITE_ALL));
	il.AddInstruction(il.Goto(doneLabel));

	il.MarkLabel(falseLabel);
	AssignEvexDfv(xedd, il);

	il.MarkLabel(doneLabel);
}


static void ConditionalTest(const int64_t addr, const xed_decoded_inst_t* xedd, LowLevelILFunction& il, uint32_t size, ExprId cond)
{
	LowLevelILLabel trueLabel, falseLabel, doneLabel;

	il.AddInstruction(
		il.If(
			cond,
			trueLabel, falseLabel
		)
	);

	il.MarkLabel(trueLabel);

	il.AddInstruction(
		il.And(size,
			ReadILOperand(il, xedd, addr, 0, 0),
			ReadILOperand(il, xedd, addr, 1, 1),
		IL_FLAGWRITE_ALL));
	il.AddInstruction(il.Goto(doneLabel));

	il.MarkLabel(falseLabel);
	AssignEvexDfv(xedd, il);

	il.MarkLabel(doneLabel);
}

bool GetLowLevelILForInstruction(Architecture* arch, const uint64_t addr, LowLevelILFunction& il, const xed_decoded_inst_t* const xedd)
{
	LowLevelILLabel trueLabel, falseLabel, doneLabel, dirFlagSet, dirFlagClear, dirFlagDone, startLabel;
	LowLevelILLabel trueLabel2, falseLabel2;

    const xed_iclass_enum_t 		xedd_iClass = xed_decoded_inst_get_iclass(xedd);
    const xed_iform_enum_t   		xedd_iForm = xed_decoded_inst_get_iform_enum(xedd);
    const xed_inst_t* const			xi = xed_decoded_inst_inst(xedd);
	// const xed_operand_values_t* const ov = xed_decoded_inst_operands_const(xedd);
    const unsigned short        	instLen = xed_decoded_inst_get_length(xedd);
	// mode_bits can be used to determine whether the current instruciton is in 16/32/64 bit mode
	const size_t                	mode_bits = xed_decoded_inst_get_machine_mode_bits(xedd);
	const size_t                	addrSize = mode_bits / 8;

    const unsigned short			opOneLen = xed_decoded_inst_operand_length_bits(xedd, 0) / 8;
    const unsigned short			opTwoLen = xed_decoded_inst_operand_length_bits(xedd, 1) / 8;
    [[maybe_unused]] const unsigned short
									opTreLen = xed_decoded_inst_operand_length_bits(xedd, 2) / 8;
    const xed_operand_t* const    	opOne = xed_inst_operand(xi, 0);
    const xed_operand_t* const    	opTwo = xed_inst_operand(xi, 1);
	// this is problematic as operand three may or may not exist at all
	// latest version of xed will complain about this
    const xed_operand_t* const    	opTre = xed_inst_operand(xi, 2);
    const xed_operand_enum_t 		opOne_name = xed_operand_name(opOne);
    const xed_operand_enum_t 		opTwo_name = xed_operand_name(opTwo);
    const xed_operand_enum_t 		opTre_name = xed_operand_name(opTre);
	const xed_reg_enum_t         	regOne = xed_decoded_inst_get_reg(xedd, opOne_name);
	const xed_reg_enum_t         	regTwo = xed_decoded_inst_get_reg(xedd, opTwo_name);
	// const xed_reg_enum_t         regTre = xed_decoded_inst_get_reg(xedd, opTre_name);
	// const xed_reg_enum_t       	baseReg1 = xed_decoded_inst_get_base_reg(xedd, 0);
	// const xed_reg_enum_t       	baseReg2 = xed_decoded_inst_get_base_reg(xedd, 1);
	const xed_reg_enum_t        	segReg1 = xed_decoded_inst_get_seg_reg (xedd, 0);
	// const xed_reg_enum_t        	segReg2 = xed_decoded_inst_get_seg_reg (xedd, 1);

    const uint64_t         			immediateOne = xed_decoded_inst_get_unsigned_immediate(xedd);
 	const int64_t     				branchDestination = xed_decoded_inst_get_branch_displacement(xedd) + addr + instLen;

	// Handle the NDD APX isa extension, this will require some classes to be lifted with an alternate operand location.
	const bool                      newDataDestination = xed_decoded_inst_get_attribute(xedd, XED_ATTRIBUTE_APX_NDD);
	const bool                      zeroUpper = xed_decoded_inst_is_apx_zu(xedd);
	const bool                      noFlags = xed_decoded_inst_get_attribute(xedd, XED_ATTRIBUTE_APX_NF);

	auto LiftAsIntrinsic = [& il, xi, xedd, addr, xedd_iForm] () mutable {

		typedef struct
		{
			uint32_t index;
			size_t width;
		} MemoryOperandWriteInfo;

		vector<RegisterOrFlag> outputs = {};
		vector<ExprId> parameters = {};
		size_t noperands = xed_inst_noperands(xi);
		vector<MemoryOperandWriteInfo> memoryOperandWrites = {};
		size_t numTempRegUsed = 0;
		for (uint32_t i = 0; i < noperands; i++)
		{
			const xed_operand_t* op = xed_inst_operand(xi, i);
			xed_operand_enum_t op_name = xed_operand_name(op);
			if (xed_operand_written(op))
			{
				if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
				{
					xed_reg_enum_t r = xed_decoded_inst_get_reg(xedd, op_name);
					outputs.push_back(RegisterOrFlag::Register(r));
				}
				else
				{
					// The intrinsic system can only accept registers or flags as outputs,
					// since it might be strange to write to an arbitrary ExprId.
					// In order to handle intrinsics that write to memory, we create a temp IL register and
					// later generate another il intrustion to write the register value to the memory
					// An example of this is:
					// 	vmovss  dword [eax], k1, xmm0 (bytes: 6762f17e091100)
					// which lifts to:
					// temp0 = _mm_mask_store_ss(k1, xmm0)
					// [eax.q].d = temp0.d
					// Note, however, it is quite rare for an intrinsic to write to memory
					size_t operandWidth = (xed_decoded_inst_operand_length_bits(xedd, i) + 7) >> 3;
					memoryOperandWrites.push_back({i, operandWidth});
					outputs.push_back(RegisterOrFlag::Register(LLIL_TEMP(numTempRegUsed)));
					numTempRegUsed++;
				}
			}
			if (xed_operand_read(op))
			{
				if (xed_operand_is_register(op_name) || xed_operand_is_memory_addressing_register(op_name))
				{
					// XED includes some things that are not actual registers in
					// xed_reg_enum_t. We'll just omit those special cases here.
					xed_reg_enum_t r = xed_decoded_inst_get_reg(xedd, op_name);
					switch(r)
					{
					case XED_REG_INVALID:
					case XED_REG_MSRS:
					case XED_REG_STACKPUSH:
					case XED_REG_STACKPOP:
					case XED_REG_ERROR:
					case XED_REG_LAST:
						continue;
					default:
						break;
					}
				}

				// XED describes only the number of bits consumed by legacy high
				// unpack register sources (XMMq/MMXd), not their bit offset.
				// Pass the whole source to the intrinsic so its high half is available.
				size_t readSize = 0;
				if (i == 1)
				{
					switch (xed_decoded_inst_get_iclass(xedd))
					{
					case XED_ICLASS_PUNPCKHBW:
					case XED_ICLASS_PUNPCKHWD:
					case XED_ICLASS_PUNPCKHDQ:
					case XED_ICLASS_PUNPCKHQDQ:
					case XED_ICLASS_UNPCKHPD:
						readSize = xed_decoded_inst_operand_length_bits(xedd, 0) / 8;
						break;
					default:
						break;
					}
				}
				parameters.push_back(ReadILOperand(il, xedd, addr, i, i, readSize));
			}
		}
		X86_INTRINSIC intrinsic = (X86_INTRINSIC)(xedd_iForm + 1000);
		if (const auto* family = X86::GetFloatCompareFamily(xedd))
		{
			const auto immediate = xed_decoded_inst_get_unsigned_immediate(xedd);
			// Match disassembly; keep noncanonical bytes in the generic intrinsic.
			if (immediate < family->PredicateCount())
			{
				intrinsic = family->pseudoIntrinsics[immediate];
				parameters.pop_back();
			}
		}
		il.AddInstruction(il.Intrinsic(outputs, intrinsic, parameters));
		// Generate IL instruction for memory writes
		for (size_t i = 0; i < memoryOperandWrites.size(); i++)
		{
			uint32_t operand = memoryOperandWrites[i].index;
			size_t openradWidth = memoryOperandWrites[i].width;
			il.AddInstruction(WriteILOperand(il, xedd, addr, operand, operand,
				il.Register(openradWidth, LLIL_TEMP(i))));
		}
	};

	switch (xedd_iClass)
	{
	case XED_ICLASS_ADC_LOCK: // TODO: Add Lock construct
	case XED_ICLASS_ADC:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.AddCarry(opSize, left, right,
					il.Flag(IL_FLAG_C), IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_ADCX:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.AddCarry(opSize, left, right,
					il.Flag(IL_FLAG_C), IL_FLAG_C)));
		break;
	}

	case XED_ICLASS_ADOX:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.AddCarry(opSize, left, right,
					il.Flag(IL_FLAG_O), IL_FLAG_O)));
		break;
	}

	case XED_ICLASS_ADD_LOCK: // TODO: Add Lock construct
	case XED_ICLASS_ADD:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
			il.Add(opSize, left, right,
				noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_AND_LOCK: // TODO: Add Lock construct
	case XED_ICLASS_AND:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opSize, left, right,
					noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_PAND:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opOneLen,
					ReadILOperand(il, xedd, addr, 0, 0),
					ReadILOperand(il, xedd, addr, 1, 1),
				0))); // PAND doesn't modify any flag.
		break;

	case XED_ICLASS_VPAND:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2),
				0))); // VPAND doesn't modify any flag
		break;

	case XED_ICLASS_ANDN:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opOneLen,
					il.Not(
						opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1)
					),
					ReadILOperand(il, xedd, addr, 2, 2),
					IL_FLAGWRITE_ALL)));
		break;
	case XED_ICLASS_PANDN:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opOneLen,
					il.Not(opOneLen, ReadILOperand(il, xedd, addr, 0, 0)),
					ReadILOperand(il, xedd, addr, 1, 1),
				0))); // PANDN doesn't modify any flag.
		break;
	case XED_ICLASS_VPANDN:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.And(opOneLen,
					il.Not(
						opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1)
					),
					ReadILOperand(il, xedd, addr, 2, 2),
				0)));
		break;

	case XED_ICLASS_BEXTR:
	{
		// Keep extraction atomic and expose the packed control as named start/length inputs.
		// A temporary result also preserves inputs when the destination aliases the control.
		il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(0))},
			opOneLen == 8 ? INTRINSIC_BEXTR64 : INTRINSIC_BEXTR32,
			{ReadILOperand(il, xedd, addr, 1, 1),
				il.LowPart(1, ReadILOperand(il, xedd, addr, 2, 2)),
				il.LowPart(1, il.LogicalShiftRight(opTreLen, ReadILOperand(il, xedd, addr, 2, 2), il.Const(1, 8)))},
			noFlags ? 0 : IL_FLAGWRITE_BEXTR));
		// Only ZF depends on the result. Keep unspecified flags on the intrinsic so that
		// semantic flag resolution cannot infer SF from the destination's sign bit.
		il.AddInstruction(il.Operand(0, il.SetRegister(opOneLen, xed_decoded_inst_get_reg(xedd, opOne_name),
			il.Register(opOneLen, LLIL_TEMP(0)), noFlags ? 0 : IL_FLAGWRITE_Z)));
		break;
	}

	case XED_ICLASS_BT:
		il.AddInstruction(il.SetFlag(IL_FLAG_C,
			il.TestBit(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				// A register bit offset is taken modulo the operand size
				(opTwo_name == XED_OPERAND_IMM0) ?
					ReadILOperand(il, xedd, addr, 1, 1) :
					il.ModUnsigned(opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1),
						il.Const(1, opOneLen * 8)))));
		break;

	case XED_ICLASS_BTC_LOCK:
	case XED_ICLASS_BTC:
		// TODO: Handle lock prefix
		il.AddInstruction(il.SetFlag(IL_FLAG_C,
			il.TestBit(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				// A register bit offset is taken modulo the operand size
				(opTwo_name == XED_OPERAND_IMM0) ?
					ReadILOperand(il, xedd, addr, 1, 1) :
					il.ModUnsigned(opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1),
						il.Const(1, opOneLen * 8)))));

		// Complement the bit specified by operand[1] in operand[0]
		// operand[0] = operand[0] ^ (1 << operand[1])
		// or in the case operand[1] is a register
		// operand[0] = operand[0] ^ (1 << (operand[1] % operand[0].size))

        if (opTwo_name == XED_OPERAND_IMM0)
        {
            il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
                il.Xor(opOneLen,
                    ReadILOperand(il, xedd, addr, 0, 0),
                    il.ShiftLeft(opOneLen,
                        il.Const(opOneLen, 1),
                            ReadILOperand(il, xedd, addr, 1, 1)))));
        }
        else
        {
            il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
                il.Xor(opOneLen,
                    ReadILOperand(il, xedd, addr, 0, 0),
                    il.ShiftLeft(opOneLen,
                        il.Const(opOneLen, 1),
                            il.ModUnsigned(opTwoLen,
                                ReadILOperand(il, xedd, addr, 1, 1),
                                il.Const(1, opOneLen * 8))))));
        }

		break;

	case XED_ICLASS_BTR_LOCK:
	case XED_ICLASS_BTR:
		// TODO: Handle lock prefix
		il.AddInstruction(il.SetFlag(IL_FLAG_C,
			il.TestBit(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				// A register bit offset is taken modulo the operand size
				(opTwo_name == XED_OPERAND_IMM0) ?
					ReadILOperand(il, xedd, addr, 1, 1) :
					il.ModUnsigned(opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1),
						il.Const(1, opOneLen * 8)))));

		// Reset the bit specified by operand[1] in operand[0]
		// operand[0] = operand[0] & ~(1 << operand[1])
		// or in the case operand[1] is a register
		// operand[0] = operand[0] & ~(1 << (operand[1] % operand[0].size))
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.And(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				il.Not(opOneLen,
					il.ShiftLeft(opOneLen,
						il.Const(opOneLen, 1),
						(opTwo_name == XED_OPERAND_IMM0) ?
							ReadILOperand(il, xedd, addr, 1, 1) :
							il.ModUnsigned(opTwoLen,
								ReadILOperand(il, xedd, addr, 1, 1),
								il.Const(1, opOneLen * 8)))))));
		break;

	case XED_ICLASS_BTS_LOCK:
	case XED_ICLASS_BTS:
		// TODO: Handle lock prefix
		il.AddInstruction(il.SetFlag(IL_FLAG_C,
			il.TestBit(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				// A register bit offset is taken modulo the operand size
				(opTwo_name == XED_OPERAND_IMM0) ?
					ReadILOperand(il, xedd, addr, 1, 1) :
					il.ModUnsigned(opTwoLen,
						ReadILOperand(il, xedd, addr, 1, 1),
						il.Const(1, opOneLen * 8)))));

		// Complement the bit specified by operand[1] in operand[0]
		// operand[0] = operand[0] | (1 << operand[1])
		// or in the case operand[1] is a register
		// operand[0] = operand[0] | (1 << (operand[1] % operand[0].size))
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.Or(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				il.ShiftLeft(opOneLen,
					il.Const(opOneLen, 1),
					(opTwo_name == XED_OPERAND_IMM0) ?
						ReadILOperand(il, xedd, addr, 1, 1) :
						il.ModUnsigned(opTwoLen,
							ReadILOperand(il, xedd, addr, 1, 1),
							il.Const(1, opOneLen * 8))))));
		break;

	case XED_ICLASS_ADDSS:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatAdd(4,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 4),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4)
			)));
		break;
	}

	case XED_ICLASS_VADDSS:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatAdd(4,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 4)
			)));
		break;
	}

	case XED_ICLASS_ADDSD:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatAdd(8,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 8),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8)
			)));
		break;
	}

	case XED_ICLASS_VADDSD:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatAdd(8,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 8)
			)));
		break;
	}

	case XED_ICLASS_SUBSS:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(4,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 4),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4)
			)));
		break;
	}

	case XED_ICLASS_VSUBSS:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(4,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 4)
			)));
		break;
	}

	case XED_ICLASS_SUBSD:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(8,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 8),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8)
			)));
		break;
	}

	case XED_ICLASS_VSUBSD:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(8,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 8
			)))
		);
		break;
	}

	case XED_ICLASS_MULSS:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(4,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 4),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4)
			)));
		break;
	}

	case XED_ICLASS_VMULSS:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(4,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 4)
			)));
		break;
	}

	case XED_ICLASS_MULSD:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(8,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 8),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8)
			)));
		break;
	}

	case XED_ICLASS_VMULSD:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(8,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 8)
			)));
		break;
	}

	case XED_ICLASS_DIVSS:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(4,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 4),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4)
			)));
		break;
	}

	case XED_ICLASS_VDIVSS:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(4,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 4)
			)));
		break;
	}

	case XED_ICLASS_DIVSD:
	{
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(8,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 8),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8)
			)));
		break;
	}

	case XED_ICLASS_VDIVSD:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(8,
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8),
				ReadFloatILOperand(il, xedd, addr, 2, 2, 8)
			)));
		break;
	}

	case XED_ICLASS_LDMXCSR:
	case XED_ICLASS_VLDMXCSR:
	{
		il.AddInstruction(
			il.SetRegister(4, XED_REG_MXCSR,
				ReadILOperand(il, xedd, addr, 0, 0)
			)
		);
		break;
	}

	case XED_ICLASS_STMXCSR:
	case XED_ICLASS_VSTMXCSR:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Register(4, XED_REG_MXCSR)
			)
		);
		break;
	}

	case XED_ICLASS_CVTSI2SS:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.IntToFloat(4,
					ReadILOperand(il, xedd, addr, 1, 1)
				)
			)
		);
		break;
	}

	case XED_ICLASS_VCVTSI2SS:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 1, 1)
			)
		);
		il.AddInstruction(
			il.SetRegister(4, regOne,
				il.IntToFloat(4,
					ReadILOperand(il, xedd, addr, 2, 2)
				)
			)
		);
		break;
	}

	case XED_ICLASS_CVTSI2SD:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.IntToFloat(8,
					ReadILOperand(il, xedd, addr, 1, 1)
				)
			)
		);
		break;
	}

	case XED_ICLASS_VCVTSI2SD:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 1, 1)
			)
		);
		il.AddInstruction(
			il.SetRegister(8, regOne,
				il.IntToFloat(8,
					ReadILOperand(il, xedd, addr, 2, 2)
				)
			)
		);
		break;
	}

	case XED_ICLASS_CVTSS2SI:
	case XED_ICLASS_VCVTSS2SI:
	case XED_ICLASS_CVTSD2SI:
	case XED_ICLASS_VCVTSD2SI:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatToInt(opOneLen,
					ReadFloatILOperand(il, xedd, addr, 1, 1)
				)
			)
		);
		break;
	}

	case XED_ICLASS_CVTTSD2SI:
	case XED_ICLASS_CVTTSS2SI:
	case XED_ICLASS_VCVTTSD2SI:
	case XED_ICLASS_VCVTTSS2SI:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatToInt(opOneLen,
					ReadFloatILOperand(il, xedd, addr, 1, 1)
				)
			)
		);
		break;
	}

	case XED_ICLASS_CVTSS2SD:
	case XED_ICLASS_CVTSD2SS:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatConvert(opOneLen,
					ReadFloatILOperand(il, xedd, addr, 1, 1)
				)
			)
		);
		break;
	}

	case XED_ICLASS_VCVTSS2SD:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 1, 1)
			)
		);
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatConvert(8,
					ReadFloatILOperand(il, xedd, addr, 2, 2)
				),
				8
			)
		);
		break;
	}

	case XED_ICLASS_VCVTSD2SS:
	{
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 1, 1)
			)
		);
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatConvert(4,
					ReadFloatILOperand(il, xedd, addr, 2, 2)
				),
				4
			)
		);
		break;
	}

	case XED_ICLASS_XLAT:
	{
		il.AddInstruction(
			il.SetRegister(
				1, XED_REG_AL,
				// the operand 0 is the MEM being read
				ReadILOperand(il, xedd, addr, 0, 0)
			)
		);
		break;
	}

	// This is a workaround to stop the type propagator from
	// making integers of size 576, which is mostly wrong
	// However, if we do implement these, it will in turn
	// cause problems with parameter resolution
	// So as for now, unimplemented is the best solution
	case XED_ICLASS_XRSTOR:
	case XED_ICLASS_XRSTOR64:
	case XED_ICLASS_XRSTORS:
	case XED_ICLASS_XRSTORS64:
	case XED_ICLASS_XSAVE:
	case XED_ICLASS_XSAVE64:
	case XED_ICLASS_XSAVEC:
	case XED_ICLASS_XSAVEC64:
	case XED_ICLASS_XSAVEOPT:
	case XED_ICLASS_XSAVEOPT64:
	case XED_ICLASS_XSAVES:
	case XED_ICLASS_XSAVES64:
		il.AddInstruction(il.Unimplemented());
		break;

	case XED_ICLASS_CALL_NEAR:
	case XED_ICLASS_CALL_FAR:
		if (
		   ((xedd_iForm == XED_IFORM_CALL_FAR_MEMp2) || (xedd_iForm == XED_IFORM_CALL_NEAR_MEMv)) &&
			(immediateOne == 0x10) &&
			(opOneLen == 4) &&
			(segReg1 == XED_REG_GS))
		{
			// Linux indirect system call (call dword [gs:0x10])
			// TODO: Implement this as a platform-specific lifting extension when such a thing
			// is possible
			il.AddInstruction(il.SystemCall());
			break;
		}

		// Turn 'call next' into a push
		if (((uint64_t)branchDestination == addr+instLen) && ((xedd_iForm == XED_IFORM_CALL_NEAR_RELBRz) || (xedd_iForm == XED_IFORM_CALL_NEAR_RELBRd)))
		{
			il.AddInstruction(
				il.Push(addrSize,
					il.ConstPointer(addrSize, addr + instLen)));
		}
		else
		{
			il.AddInstruction(
				il.Call(
					ReadILOperand(il, xedd, addr, 0, 0)));
		}
		break;

	case XED_ICLASS_CBW:
		il.AddInstruction(il.SetRegister(2, XED_REG_AX, il.SignExtend(2, il.Register(1, XED_REG_AL))));
		break;

	case XED_ICLASS_CDQ:
		// Only edx is written; writing eax back would clear the upper half of rax in 64-bit mode
		il.AddInstruction(il.SetRegister(4, XED_REG_EDX, il.ArithShiftRight(4, il.Register(4, XED_REG_EAX), il.Const(1, 31))));
		break;

	case XED_ICLASS_CLC:
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.Const(1, 0)));
		break;

	case XED_ICLASS_CLD:
		il.AddInstruction(il.SetFlag(IL_FLAG_D, il.Const(1, 0)));
		break;

	case XED_ICLASS_CMC:
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.Xor(1, il.Flag(IL_FLAG_C), il.Const(1, 1))));
		break;

	case XED_ICLASS_CMOVO:
	case XED_ICLASS_CFCMOVO:
		CMovFlagCond(addr, xedd, il, LLFC_O);
		break;

	case XED_ICLASS_CMOVNO:
	case XED_ICLASS_CFCMOVNO:
		CMovFlagCond(addr, xedd, il, LLFC_NO);
		break;

	case XED_ICLASS_CMOVB:
	case XED_ICLASS_FCMOVB:
	case XED_ICLASS_CFCMOVB:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_LT);
		break;

	case XED_ICLASS_CMOVNB:
	case XED_ICLASS_FCMOVNB:
	case XED_ICLASS_CFCMOVNB:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_GE);
		break;

	case XED_ICLASS_CMOVZ:
	case XED_ICLASS_FCMOVE:
	case XED_ICLASS_CFCMOVZ:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_E);
		break;

	case XED_ICLASS_CMOVNZ:
	case XED_ICLASS_FCMOVNE:
	case XED_ICLASS_CFCMOVNZ:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_NE);
		break;

	case XED_ICLASS_CMOVBE:
	case XED_ICLASS_FCMOVBE:
	case XED_ICLASS_CFCMOVBE:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_LE);
		break;

	case XED_ICLASS_CMOVNBE:
	case XED_ICLASS_FCMOVNBE:
	case XED_ICLASS_CFCMOVNBE:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_GT);
		break;

	case XED_ICLASS_CMOVS:
	case XED_ICLASS_CFCMOVS:
		CMovFlagCond(addr, xedd, il, LLFC_NEG);
		break;

	case XED_ICLASS_CMOVNS:
	case XED_ICLASS_CFCMOVNS:
		CMovFlagCond(addr, xedd, il, LLFC_POS);
		break;

	case XED_ICLASS_CMOVP:
	case XED_ICLASS_FCMOVU:
	case XED_ICLASS_CFCMOVP:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_PE);
		break;

	case XED_ICLASS_CMOVNP:
	case XED_ICLASS_FCMOVNU:
	case XED_ICLASS_CFCMOVNP:
		CMovFlagGroup(addr, xedd, il, IL_FLAG_GROUP_PO);
		break;

	case XED_ICLASS_CMOVL:
	case XED_ICLASS_CFCMOVL:
		CMovFlagCond(addr, xedd, il, LLFC_SLT);
		break;

	case XED_ICLASS_CMOVNL:
	case XED_ICLASS_CFCMOVNL:
		CMovFlagCond(addr, xedd, il, LLFC_SGE);
		break;

	case XED_ICLASS_CMOVLE:
	case XED_ICLASS_CFCMOVLE:
		CMovFlagCond(addr, xedd, il, LLFC_SLE);
		break;

	case XED_ICLASS_CMOVNLE:
	case XED_ICLASS_CFCMOVNLE:
		CMovFlagCond(addr, xedd, il, LLFC_SGT);
		break;

	case XED_ICLASS_CMP:
	case XED_ICLASS_CCMPT:
		il.AddInstruction(
			il.Sub(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				ReadILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_ALL));
		break;

	case XED_ICLASS_CCMPO:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_O));
		break;

	case XED_ICLASS_CCMPNO:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_NO));
		break;

	case XED_ICLASS_CCMPB:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_LT));
		break;

	case XED_ICLASS_CCMPNB:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_GE));
		break;

	case XED_ICLASS_CCMPZ:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_E));
		break;

	case XED_ICLASS_CCMPNZ:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_NE));
		break;

	case XED_ICLASS_CCMPBE:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_LE));
		break;

	case XED_ICLASS_CCMPNBE:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_GT));
		break;

	case XED_ICLASS_CCMPS:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_NEG));
		break;

	case XED_ICLASS_CCMPNS:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_POS));
		break;

	case XED_ICLASS_CCMPL:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SLT));
		break;

	case XED_ICLASS_CCMPNL:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SGE));
		break;

	case XED_ICLASS_CCMPLE:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SLE));
		break;

	case XED_ICLASS_CCMPNLE:
		ConditionalCmp(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SGT));
		break;

	case XED_ICLASS_CCMPF:
		AssignEvexDfv(xedd, il);
		break;

	case XED_ICLASS_REPE_CMPSQ:
	case XED_ICLASS_REPNE_CMPSQ:
	case XED_ICLASS_CMPSQ:
	case XED_ICLASS_REPE_CMPSD:
	case XED_ICLASS_REPNE_CMPSD:
	case XED_ICLASS_CMPSD:
	case XED_ICLASS_REPE_CMPSW:
	case XED_ICLASS_REPNE_CMPSW:
	case XED_ICLASS_CMPSW:
	case XED_ICLASS_REPE_CMPSB:
	case XED_ICLASS_REPNE_CMPSB:
	case XED_ICLASS_CMPSB:
	{
		// Index and count registers are selected and stepped at the effective address width (0x67 narrows it).
		const size_t strSize = GetEffectiveAddressSize(xedd);
		size_t argSize = 1;
		uint32_t srcReg = GetSourceIndexRegister(strSize);
		uint32_t dstReg = GetDestinationIndexRegister(strSize);
		switch (xedd_iClass)
		{
		case XED_ICLASS_REPE_CMPSB:
		case XED_ICLASS_REPNE_CMPSB:
		case XED_ICLASS_CMPSB:
			argSize = 1;
			break;
		case XED_ICLASS_REPE_CMPSW:
		case XED_ICLASS_REPNE_CMPSW:
		case XED_ICLASS_CMPSW:
			argSize = 2;
			break;
		case XED_ICLASS_REPE_CMPSD:
		case XED_ICLASS_REPNE_CMPSD:
		case XED_ICLASS_CMPSD:
			argSize = 4;
			break;
		case XED_ICLASS_REPE_CMPSQ:
		case XED_ICLASS_REPNE_CMPSQ:
		case XED_ICLASS_CMPSQ:
			argSize = 8;
			break;
		default:
			break;
		}

		Repeat(xedd, il, [&] (){
			DirFlagIf(il,
				[&] ()
				{
					il.AddInstruction(il.Sub(argSize, il.Load(argSize, StringAddress(il, xedd, srcReg)), il.Load(argSize, StringAddress(il, xedd, dstReg)), IL_FLAGWRITE_ALL));
				},
				[&] () // Dirflag is 1
				{
					il.AddInstruction(il.SetRegister(strSize, srcReg, il.Sub(strSize, il.Register(strSize, srcReg), il.Const(1, argSize))));
					il.AddInstruction(il.SetRegister(strSize, dstReg, il.Sub(strSize, il.Register(strSize, dstReg), il.Const(1, argSize))));
				},
				[&] () // Dirflag is 0
				{
					il.AddInstruction(il.SetRegister(strSize, srcReg, il.Add(strSize, il.Register(strSize, srcReg), il.Const(1, argSize))));
					il.AddInstruction(il.SetRegister(strSize, dstReg, il.Add(strSize, il.Register(strSize, dstReg), il.Const(1, argSize))));
				});
		});
		break;
	}

	case XED_ICLASS_PALIGNR:
	{
		// the immediate for palignr is smaller than 32
		u_char nshiftBytes = (u_char)xed_decoded_inst_get_unsigned_immediate(xedd);
		size_t nShiftBits = 8 * nshiftBytes;
		size_t regSize = opOneLen;
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(regSize,
					il.LogicalShiftRight(regSize, ReadILOperand(il, xedd, addr, 1, 1), il.Const(1, nShiftBits)),
					il.ShiftLeft(regSize,
						ReadILOperand(il, xedd, addr, 0, 0),
						il.Const(1, 8 * (regSize - nshiftBytes))
					)
				)
			)
		);
		break;
	}
	case XED_ICLASS_VPALIGNR:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		// the immediate for palignr is smaller than 32
		u_char nshiftBytes = (u_char)xed_decoded_inst_get_unsigned_immediate(xedd);
		size_t nShiftBits = 8 * nshiftBytes;
		size_t regSize = opOneLen;
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(regSize,
					il.LogicalShiftRight(regSize, ReadILOperand(il, xedd, addr, 2, 2), il.Const(1, nShiftBits)),
					il.ShiftLeft(regSize,
						ReadILOperand(il, xedd, addr, 1, 1),
						il.Const(1, 8 * (regSize - nshiftBytes))
					)
				)
			)
		);
		break;
	}

	case XED_ICLASS_CQO:
		il.AddInstruction(il.SetRegisterSplit(8, XED_REG_RDX, XED_REG_RAX, il.SignExtend(16, il.Register(8, XED_REG_RAX))));
		break;

	case XED_ICLASS_CWD:
		il.AddInstruction(il.SetRegisterSplit(2, XED_REG_DX, XED_REG_AX, il.SignExtend(4, il.Register(2, XED_REG_AX))));
		break;

	case XED_ICLASS_CWDE:
		il.AddInstruction(il.SetRegister(4, XED_REG_EAX, il.SignExtend(4, il.Register(2, XED_REG_AX))));
		break;

	case XED_ICLASS_CDQE:
		il.AddInstruction(il.SetRegister(8, XED_REG_RAX, il.SignExtend(8, il.Register(4, XED_REG_EAX))));
		break;

	case XED_ICLASS_DEC_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_DEC:
	{
		ExprId src;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			src = ReadILOperand(il, xedd, addr, 0, 0);
		}
		else
		{
			// new data destination
			src = ReadILOperand(il, xedd, addr, 1, 1);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Sub(opSize,
					src,
					il.Const(opOneLen, 1),
				noFlags ? 0 : IL_FLAGWRITE_NOCARRY)
			)
		);
		break;
	}

	case XED_ICLASS_DIV:
		// TODO: flags set and handle noFlags?
		il.AddInstruction(
			il.SetRegister(opOneLen,
				LLIL_TEMP(2),
				ReadILOperand(il, xedd, addr, 0, 0)));

		switch (opOneLen)
		{
		case 1:
			il.AddInstruction(
				il.SetRegister(1,
					LLIL_TEMP(0),
					il.DivDoublePrecUnsigned(1,
						il.Register(2, XED_REG_AX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(il.SetRegister(1,
				LLIL_TEMP(1),
				il.ModDoublePrecUnsigned(1,
					il.Register(2, XED_REG_AX),
					il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(1,
					XED_REG_AL,
					il.Register(1, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(1,
					XED_REG_AH,
					il.Register(1, LLIL_TEMP(1))));
			break;

		case 2:
			il.AddInstruction(
				il.SetRegister(2,
					LLIL_TEMP(0),
					il.DivDoublePrecUnsigned(2,
						il.RegisterSplit(2,
							XED_REG_DX,
							XED_REG_AX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(2,
					LLIL_TEMP(1),
					il.ModDoublePrecUnsigned(2,
						il.RegisterSplit(2,
							XED_REG_DX,
							XED_REG_AX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(2,
					XED_REG_AX,
					il.Register(2, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(2,
					XED_REG_DX,
					il.Register(2, LLIL_TEMP(1))));
			break;

		case 4:
			il.AddInstruction(
				il.SetRegister(4,
					LLIL_TEMP(0),
					il.DivDoublePrecUnsigned(4,
						il.RegisterSplit(4,
							XED_REG_EDX,
							XED_REG_EAX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(4,
					LLIL_TEMP(1),
					il.ModDoublePrecUnsigned(4,
						il.RegisterSplit(4,
							XED_REG_EDX,
							XED_REG_EAX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(4,
					XED_REG_EAX,
					il.Register(4, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(4,
					XED_REG_EDX,
					il.Register(4, LLIL_TEMP(1))));
			break;

		case 8:
			il.AddInstruction(il.SetRegister(8,
				LLIL_TEMP(0),
				il.DivDoublePrecUnsigned(8,
					il.RegisterSplit(8,
						XED_REG_RDX,
						XED_REG_RAX),
					il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(8,
					LLIL_TEMP(1),
					il.ModDoublePrecUnsigned(8,
						il.RegisterSplit(8,
							XED_REG_RDX,
							XED_REG_RAX),
						il.Register(opOneLen, LLIL_TEMP(2)))));

			il.AddInstruction(
				il.SetRegister(8,
					XED_REG_RAX,
					il.Register(8, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(8,
					XED_REG_RDX,
					il.Register(8, LLIL_TEMP(1))));
			break;

		default:
			il.AddInstruction(il.Undefined());
			break;
		}
		break;

	case XED_ICLASS_ENTER:
	{
		uint32_t baseReg = GetFramePointer(addrSize);
		uint32_t stackReg = GetStackPointer(addrSize);
		uint64_t nestingLevel = xed_decoded_inst_get_second_immediate(xedd) & 0x1f;
		il.AddInstruction(il.Push(addrSize, il.Register(addrSize, baseReg)));
		il.AddInstruction(il.SetRegister(addrSize, LLIL_TEMP(0), il.Register(addrSize, stackReg)));
		for (uint64_t i = 1; i < nestingLevel; i++)
		{
			il.AddInstruction(il.SetRegister(addrSize, baseReg,
				il.Sub(addrSize, il.Register(addrSize, baseReg), il.Const(addrSize, addrSize))));
			il.AddInstruction(il.Push(addrSize, il.Load(addrSize, il.Register(addrSize, baseReg))));
		}
		if (nestingLevel != 0)
			il.AddInstruction(il.Push(addrSize, il.Register(addrSize, LLIL_TEMP(0))));
		il.AddInstruction(il.SetRegister(addrSize, baseReg, il.Register(addrSize, LLIL_TEMP(0))));
		if (immediateOne)
			il.AddInstruction(il.SetRegister(addrSize, stackReg,
				il.Sub(addrSize,
					il.Register(addrSize, stackReg),
					il.Const(addrSize, immediateOne))));
		break;
	}

	case XED_ICLASS_IDIV:
		// TODO: flags set and handle noFlags?
		switch (opOneLen)
		{
		case 1:
			il.AddInstruction(il.SetRegister(1,
				LLIL_TEMP(0),
				il.DivDoublePrecSigned(1,
					il.Register(2, XED_REG_AX),
					ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(il.SetRegister(1,
				LLIL_TEMP(1),
				il.ModDoublePrecSigned(1,
					il.Register(2, XED_REG_AX),
					ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(1,
					XED_REG_AL,
					il.Register(1, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(1,
					XED_REG_AH,
					il.Register(1, LLIL_TEMP(1))));
			break;

		case 2:
			il.AddInstruction(
				il.SetRegister(2,
					LLIL_TEMP(0),
					il.DivDoublePrecSigned(2,
						il.RegisterSplit(2,
							XED_REG_DX,
							XED_REG_AX),
						ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(2,
					LLIL_TEMP(1),
					il.ModDoublePrecSigned(2,
						il.RegisterSplit(2,
							XED_REG_DX,
							XED_REG_AX),
						ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(2,
					XED_REG_AX,
					il.Register(2, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(2,
					XED_REG_DX,
					il.Register(2, LLIL_TEMP(1))));
			break;

		case 4:
			il.AddInstruction(il.SetRegister(4,
				LLIL_TEMP(0),
				il.DivDoublePrecSigned(4,
					il.RegisterSplit(4,
						XED_REG_EDX,
						XED_REG_EAX),
					ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(4,
					LLIL_TEMP(1),
					il.ModDoublePrecSigned(4,
						il.RegisterSplit(4,
							XED_REG_EDX,
							XED_REG_EAX),
						ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(4,
					XED_REG_EAX,
					il.Register(4, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(4,
					XED_REG_EDX,
					il.Register(4, LLIL_TEMP(1))));
			break;

		case 8:
			il.AddInstruction(
				il.SetRegister(8,
					LLIL_TEMP(0),
					il.DivDoublePrecSigned(8,
						il.RegisterSplit(8,
							XED_REG_RDX,
							XED_REG_RAX),
						ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(8,
					LLIL_TEMP(1),
					il.ModDoublePrecSigned(8,
						il.RegisterSplit(8,
							XED_REG_RDX,
							XED_REG_RAX),
						ReadILOperand(il, xedd, addr, 0, 0))));

			il.AddInstruction(
				il.SetRegister(8,
					XED_REG_RAX,
					il.Register(8, LLIL_TEMP(0))));

			il.AddInstruction(
				il.SetRegister(8,
					XED_REG_RDX,
					il.Register(8, LLIL_TEMP(1))));
			break;

		default:
			il.AddInstruction(il.Undefined());
			break;
		}
		break;

	case XED_ICLASS_IMUL:
		switch (xedd_iForm)
		{
		case XED_IFORM_IMUL_GPR8:
		case XED_IFORM_IMUL_GPRv:
		case XED_IFORM_IMUL_MEMb:
		case XED_IFORM_IMUL_MEMv:
			switch (opOneLen)
			{
			case 1:
				il.AddInstruction(
					il.SetRegister(2,
						XED_REG_AX,
						il.MultDoublePrecSigned(1,
							il.Register(1, XED_REG_AL),
							ReadILOperand(il, xedd, addr, 0, 0),
							noFlags ? 0 : IL_FLAGWRITE_CO)));
				break;
			case 2:
				il.AddInstruction(
					il.SetRegisterSplit(2,
						XED_REG_DX,
						XED_REG_AX,
						il.MultDoublePrecSigned(2,
							il.Register(2, XED_REG_AX),
							ReadILOperand(il, xedd, addr, 0, 0),
							noFlags ? 0 : IL_FLAGWRITE_CO)));
				break;
			case 4:
				il.AddInstruction(
					il.SetRegisterSplit(4,
						XED_REG_EDX,
						XED_REG_EAX,
						il.MultDoublePrecSigned(4,
							il.Register(4, XED_REG_EAX),
							ReadILOperand(il, xedd, addr, 0, 0),
							noFlags ? 0 : IL_FLAGWRITE_CO)));
				break;
			case 8:
				il.AddInstruction(
					il.SetRegisterSplit(8,
						XED_REG_RDX,
						XED_REG_RAX,
						il.MultDoublePrecSigned(8,
							il.Register(8, XED_REG_RAX),
							ReadILOperand(il, xedd, addr, 0, 0),
							noFlags ? 0 : IL_FLAGWRITE_CO)));
				break;
			default:
				il.AddInstruction(il.Undefined());
				break;
			}
			break;

		case XED_IFORM_IMUL_GPRv_GPRv:
		case XED_IFORM_IMUL_GPRv_MEMv:
		{
			ExprId left, right;
			if (!newDataDestination)
			{
				// nothing special
				left = ReadILOperand(il, xedd, addr, 0, 0);
				right = ReadILOperand(il, xedd, addr, 1, 1);
			}
			else
			{
				// new data destination
				left = ReadILOperand(il, xedd, addr, 1, 1);
				right = ReadILOperand(il, xedd, addr, 2, 2);
			}

			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Mult(opOneLen, left, right,
						IL_FLAGWRITE_CO)));
			break;
		}

		case XED_IFORM_IMUL_GPRv_GPRv_IMMb:
		case XED_IFORM_IMUL_GPRv_GPRv_IMMz:
		case XED_IFORM_IMUL_GPRv_MEMv_IMMb:
		case XED_IFORM_IMUL_GPRv_MEMv_IMMz:
		default:
		{
			ExprId value = il.Mult(opOneLen,
				ReadILOperand(il, xedd, addr, 1, 1),
				ReadILOperand(il, xedd, addr, 2, 2),
			IL_FLAGWRITE_CO);

			if (zeroUpper && (opOneLen == 1 || opOneLen == 2))
				value = il.ZeroExtend(8, value);

			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, value));
		}

		}
		break;

	case XED_ICLASS_INC_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_INC:
	{
		ExprId src;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			src = ReadILOperand(il, xedd, addr, 0, 0);
		}
		else
		{
			// new data destination
			src = ReadILOperand(il, xedd, addr, 1, 1);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Add(opSize,
					src,
					il.Const(opSize, 1),
					noFlags ? 0 : IL_FLAGWRITE_NOCARRY)));
		break;
	}

	case XED_ICLASS_INT:
		switch (immediateOne)
		{
			case 0x29:
				il.AddInstruction(il.Trap(TRAP_GPF));
				break;
			case 0x80:
				il.AddInstruction(il.SystemCall());
				break;
			default:
				il.AddInstruction(il.Trap(immediateOne));
				break;
		}
		break;

	case XED_ICLASS_INT3:
		il.AddInstruction(il.Breakpoint());
		break;

	case XED_ICLASS_JMP:
	case XED_ICLASS_JMPABS:
		if (opOne_name == XED_OPERAND_RELBR)
		{
			BNLowLevelILLabel* label = il.GetLabelForAddress(arch, branchDestination);
			if (label)
				il.AddInstruction(il.Goto(*label));
			else
				il.AddInstruction(il.Jump(il.ConstPointer(addrSize, branchDestination)));
		}
		else
			il.AddInstruction(il.Jump(ReadILOperand(il, xedd, addr, 0, 0)));
		return false;

	case XED_ICLASS_JO:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_O), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNO:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_NO), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JB:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_LT), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNB:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_GE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JZ:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_E), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNZ:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_NE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JBE:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_LE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNBE:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_GT), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JS:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_NEG), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNS:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_POS), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JP:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_PE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNP:
		ConditionalJump(arch, il, il.FlagGroup(IL_FLAG_GROUP_PO), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JL:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_SLT), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNL:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_SGE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JLE:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_SLE), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JNLE:
		ConditionalJump(arch, il, il.FlagCondition(LLFC_SGT), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JCXZ:
		ConditionalJump(arch, il, il.CompareEqual(2, il.Register(2, XED_REG_CX), il.Const(2, 0)), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JECXZ:
		ConditionalJump(arch, il, il.CompareEqual(4, il.Register(4, XED_REG_ECX), il.Const(4, 0)), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_JRCXZ:
		ConditionalJump(arch, il, il.CompareEqual(8, il.Register(8, XED_REG_RCX), il.Const(8, 0)), addrSize, branchDestination, addr + instLen);
		return false;

	case XED_ICLASS_LAHF:
		// Bit 1 of EFLAGS is reserved and always set
		il.AddInstruction(il.SetRegister(1, XED_REG_AH,
			il.Or(1, il.FlagBit(1, IL_FLAG_S, 7),
			il.Or(1, il.FlagBit(1, IL_FLAG_Z, 6),
			il.Or(1, il.FlagBit(1, IL_FLAG_A, 4),
			il.Or(1, il.FlagBit(1, IL_FLAG_P, 2),
			il.Or(1, il.Const(1, 2), il.FlagBit(1, IL_FLAG_C, 0))))))));
		break;

	case XED_ICLASS_LEAVE:
		il.AddInstruction(
			il.SetRegister(addrSize,
				GetStackPointer(addrSize),
				il.Register(addrSize, GetFramePointer(addrSize))));

		il.AddInstruction(
			il.SetRegister(addrSize,
				GetFramePointer(addrSize),
				il.Pop(addrSize)));
		break;

	case XED_ICLASS_LOOP:
		if (addrSize == 4)
		{
			il.AddInstruction(il.SetRegister(4, XED_REG_ECX, il.Sub(4, il.Register(4, XED_REG_ECX), il.Const(4, 1))));
			ConditionalJump(arch, il,
				il.CompareNotEqual(4,
					il.Register(4, XED_REG_ECX),
					il.Const(4, 0)),
				addrSize, branchDestination, addr + instLen);
		}
		else
		{
			il.AddInstruction(il.SetRegister(8, XED_REG_RCX, il.Sub(8, il.Register(8, XED_REG_RCX), il.Const(8, 1))));
			ConditionalJump(arch, il,
				il.CompareNotEqual(8,
					il.Register(8, XED_REG_RCX),
					il.Const(8, 0)),
				addrSize, branchDestination, addr + instLen);
		}
		return false;

	case XED_ICLASS_LOOPE:
		if (addrSize == 4)
		{
			il.AddInstruction(il.SetRegister(4, XED_REG_ECX, il.Sub(4, il.Register(4, XED_REG_ECX), il.Const(4, 1))));
			ConditionalJump(arch, il,
				il.Or(0,
					il.FlagGroup(IL_FLAG_GROUP_E),
					il.CompareNotEqual(4,
						il.Register(4, XED_REG_ECX),
						il.Const(4, 0))),
				addrSize, branchDestination, addr + instLen);
		}
		else
		{
			il.AddInstruction(il.SetRegister(8, XED_REG_RCX, il.Sub(8, il.Register(8, XED_REG_RCX), il.Const(8, 1))));
			ConditionalJump(arch, il,
				il.Or(0,
					il.FlagGroup(IL_FLAG_GROUP_E),
					il.CompareNotEqual(8,
						il.Register(8, XED_REG_RCX),
						il.Const(8, 0))),
				addrSize, branchDestination, addr + instLen);
		}
		return false;

	case XED_ICLASS_LOOPNE:
		if (addrSize == 4)
		{
			il.AddInstruction(il.SetRegister(4, XED_REG_ECX, il.Sub(4, il.Register(4, XED_REG_ECX), il.Const(4, 1))));
			ConditionalJump(arch, il,
				il.And(0,
					il.FlagGroup(IL_FLAG_GROUP_NE),
					il.CompareNotEqual(4,
						il.Register(4, XED_REG_ECX),
						il.Const(4, 0))),
				addrSize, branchDestination, addr + instLen);
		}
		else
		{
			il.AddInstruction(il.SetRegister(8, XED_REG_RCX, il.Sub(8, il.Register(8, XED_REG_RCX), il.Const(8, 1))));
			ConditionalJump(arch, il,
				il.And(0,
					il.FlagGroup(IL_FLAG_GROUP_NE),
					il.CompareNotEqual(8,
						il.Register(8, XED_REG_RCX),
						il.Const(8, 0))),
				addrSize, branchDestination, addr + instLen);
		}
		return false;

	case XED_ICLASS_LEA:
	{
		// The address is computed at the effective address width, then zero-extended or truncated to the
		// destination (lea rax, [ecx] zero-extends; lea eax, [rcx] truncates).
		const size_t leaAddrSize = GetEffectiveAddressSize(xedd);
		ExprId leaAddr = GetILOperandMemoryAddress(il, xedd, addr, 1, 1);
		if (opOneLen > leaAddrSize)
			leaAddr = il.ZeroExtend(opOneLen, leaAddr);
		else if (opOneLen < leaAddrSize)
			leaAddr = il.LowPart(opOneLen, leaAddr);
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, leaAddr));
		break;
	}

	case XED_ICLASS_REP_LODSB:
	case XED_ICLASS_REP_LODSD:
	case XED_ICLASS_REP_LODSQ:
	case XED_ICLASS_REP_LODSW:
	case XED_ICLASS_LODSB:
	case XED_ICLASS_LODSW:
	case XED_ICLASS_LODSD:
	case XED_ICLASS_LODSQ:
	{
		// Index and count registers are selected and stepped at the effective address width (0x67 narrows it).
		const size_t strSize = GetEffectiveAddressSize(xedd);
		size_t loadSize;
		uint32_t dstReg;
		uint32_t srcReg = GetSourceIndexRegister(strSize);
		switch (xedd_iClass)
		{
		case XED_ICLASS_LODSW:
		case XED_ICLASS_REP_LODSW:
			loadSize = 2; dstReg = XED_REG_AX; break;
		case XED_ICLASS_LODSD:
		case XED_ICLASS_REP_LODSD:
			loadSize = 4; dstReg = XED_REG_EAX; break;
		case XED_ICLASS_LODSQ:
		case XED_ICLASS_REP_LODSQ:
			loadSize = 8; dstReg = XED_REG_RAX; break;
		case XED_ICLASS_REP_LODSB:
		default:
			loadSize = 1; dstReg = XED_REG_AL;
		}

		Repeat(xedd, il, [&] (){
			DirFlagIf(il,
				[&] ()
				{
					il.AddInstruction(il.SetRegister(loadSize, dstReg, il.Load(loadSize, StringAddress(il, xedd, srcReg))));
				},
				[&] () // Dirflag is 1
				{
					il.AddInstruction(il.SetRegister(strSize, srcReg, il.Sub(strSize, il.Register(strSize, srcReg), il.Const(1, loadSize))));
				},
				[&] () // Dirflag is 0
				{
					il.AddInstruction(il.SetRegister(strSize, srcReg, il.Add(strSize, il.Register(strSize, srcReg), il.Const(1, loadSize))));
				});
		});
		break;
	}

	case XED_ICLASS_MOV:
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					ReadILOperand(il, xedd, addr, 1, 1)));
		break;

	case XED_ICLASS_MOVD:
	case XED_ICLASS_MOVQ:
	case XED_ICLASS_VMOVD:
	case XED_ICLASS_VMOVQ:
	case XED_ICLASS_MOVDIRI:
		if (opOneLen > opTwoLen)
		{
			// This may add unneeded zero-extends, but MLIL will optimize them out
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ZeroExtend(opOneLen,
						ReadILOperand(il, xedd, addr, 1, 1, opTwoLen)),
				opOneLen));
		}
		else
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					ReadILOperand(il, xedd, addr, 1, 1, opTwoLen),
				opOneLen));
		}
		break;

	case XED_ICLASS_MOVDIR64B:
		// Special case:
		// Moves 64-bytes as direct-store with 64-byte write atomicity from source memory address to destination memory address.
		// The source operand is a normal memory operand. The destination operand is a memory location specified in a general-purpose register.
		// ...
		// MOVDIR64B requires the destination address to be 64-byte aligned. No alignment restriction is enforced for source operand.
		//
		// Lifting to the intrinsic is still semantically inaccurate, but we don't currently have a way to represent atomic writes:
		// movdir64b rax, zmmword [rbx]
		//
		// temp0 = _movdir64b(rax, [rbx].64, rax)
		// [rax].64 = temp0.64
		LiftAsIntrinsic();
		break;

	case XED_ICLASS_MOVSX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.SignExtend(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1))));
		break;

	case XED_ICLASS_MOVSXD:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.SignExtend(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1))));
		break;

	case XED_ICLASS_MOVZX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.ZeroExtend(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1))));
		break;

	case XED_ICLASS_MOVUPS:
	case XED_ICLASS_MOVAPS:
	case XED_ICLASS_MOVDQA:
	case XED_ICLASS_MOVDQU:
	case XED_ICLASS_VMOVUPS:
	case XED_ICLASS_VMOVAPS:
	case XED_ICLASS_VMOVDQA:
	case XED_ICLASS_VMOVDQU:
	case XED_ICLASS_LDDQU:
	case XED_ICLASS_MOVAPD:
	case XED_ICLASS_VMOVAPD:
	case XED_ICLASS_MOVUPD:
	case XED_ICLASS_VMOVUPD:
	{
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, ReadILOperand(il, xedd, addr, 1, 1)));
		break;
	}

	case XED_ICLASS_MOVSS:
		if (xed_operand_is_register(opTwo_name))
		{
			// movss xmm, xmm / movss mem, xmm
			// low 32 bits of dst equals low 32 bits of src xmm reg;
			// for an xmm dst the upper bits are left unchanged
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LowPart(4, il.Register(16, regTwo))));
		}
		else // movss xmm, m32
		{
			// low 32 bits of dst xmm reg equals the 32-bit load;
			// the high bits are zeroed
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ZeroExtend(16,
						il.Load(4,
							GetILOperandMemoryAddress(il, xedd, addr, 1, 1)))));
		}
		break;

	case XED_ICLASS_VMOVSS:
	{
		uint32_t noperands = xed_inst_noperands(xi);
		if (noperands == 2)
			// nothing special here
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, ReadILOperand(il, xedd, addr, 1, 1)));
		else
		{
			if (xed_classify_avx512(xedd))
			{
				LiftAsIntrinsic();
				break;
			}
			// the three operands form
			// DEST[31:0] <- SRC2[31:0]
			// DEST[127:32] <- SRC1[127:32]
			// DEST[MAXVL-1:128] <- 0
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.And(4, ReadILOperand(il, xedd, addr, 2, 2), il.Const(4, 0xffffffff))
				)
			);
			// il.Const() only supports constant up to uint64_t so far so I cannot use this mask
			// here I first shift right and then shift left
			// __uint128_t mask = (__uint128_t)0xffffffffffffffffffffffff00000000;
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Or(opOneLen,
						ReadILOperand(il, xedd, addr, 0, 0),
						il.ShiftLeft(
							opOneLen,
							il.LogicalShiftRight(opOneLen,
								ReadFloatILOperand(il, xedd, addr, 1, 1, opOneLen),
								// vmovss ONLY suppors xmm, so we do not need to branch on operand size
								il.Const(1, 32)
							),
							il.Const(1, 32)
						)
					)
				)
			);
		}
		break;
	}

	case XED_ICLASS_MOVNTDQ:
	case XED_ICLASS_MOVNTDQA:
	case XED_ICLASS_MOVNTI:
	case XED_ICLASS_MOVNTPD:
	case XED_ICLASS_MOVNTPS:
	case XED_ICLASS_MOVNTQ:
	case XED_ICLASS_MOVNTSD:
	case XED_ICLASS_MOVNTSS:

	case XED_ICLASS_VMOVNTDQ:
	case XED_ICLASS_VMOVNTDQA:
	case XED_ICLASS_VMOVNTPD:
	case XED_ICLASS_VMOVNTPS:

		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, ReadILOperand(il, xedd, addr, 1, 1)));
		break;

	case XED_ICLASS_MOVLPD:
	case XED_ICLASS_MOVLPS:
	case XED_ICLASS_VMOVLPD:
	case XED_ICLASS_VMOVLPS:
	{
		if (xed_inst_noperands(xi) == 2)
		{
			// MOVLPD xmm1, m64
			// VMOVLPD m64, xmm1
			// DEST[63:0] ← SRC[63:0]
			// DEST[MAXVL-1:64] (Unmodified)
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					ReadILOperand(il, xedd, addr, 1, 1, 8),
					8
				)
			);
		}
		else
		{
			// VMOVLPD xmm2, xmm1, m64
			// DEST[63:0] ← SRC2[63:0]
			// DEST[127:64] ← SRC1[127:64]
			// DEST[MAXVL-1:128] ← 0

			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Or(
						16,
						ReadILOperand(il, xedd, addr, 2, 2, 8),
						il.And(
							16,
							ReadILOperand(il, xedd, addr, 1, 1, 16),
							il.ShiftLeft(16,
								il.Const(8, 0xffffffffffffffff),
								il.Const(1, 64))
						)
					),
					16
				)
			);
		}
		break;
	}

	case XED_ICLASS_MOVHPD:
	case XED_ICLASS_MOVHPS:
	case XED_ICLASS_VMOVHPD:
	case XED_ICLASS_VMOVHPS:
	{
		if (xed_inst_noperands(xi) == 2)
		{
			// MOVHPD xmm1, m64
			// DEST[63:0] (Unmodified)
			// DEST[127:64] ← SRC[63:0]
			// DEST[MAXVL-1:128] (Unmodified)

			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Or(
						16,
						ReadILOperand(il, xedd, addr, 0, 0, 8),
						il.ShiftLeft(
							16,
							ReadILOperand(il, xedd, addr, 1, 1, 8),
							il.Const(1, 64)
						)
					),
					16
				)
			);
		}
		else
		{
			// VMOVHPD xmm2, xmm1, m64
			// DEST[63:0] ← SRC1[63:0]
			// DEST[127:64] ← SRC2[63:0]
			// DEST[MAXVL-1:128] ← 0

			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Or(
						16,
						ReadILOperand(il, xedd, addr, 1, 1, 8),
						il.ShiftLeft(
							16,
							ReadILOperand(il, xedd, addr, 2, 2, 8),
							il.Const(1, 64)
						)
					),
					16
				)
			);
		}
		break;
	}

	case XED_ICLASS_MOVHLPS:
	{
		// MOVHLPS xmm1, xmm2
		// DEST[63:0] ← SRC[127:64]
		// DEST[MAXVL-1:64] (Unmodified)

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.LogicalShiftRight(
					16,
					ReadILOperand(il, xedd, addr, 1, 1, 16),
					il.Const(1, 64)
				),
				8
			)
		);
		break;
	}

	case XED_ICLASS_VMOVHLPS:
	{
		// VMOVHLPS xmm1, xmm2, xmm3
		// DEST[63:0] ← SRC2[127:64]
		// DEST[127:64] ← SRC1[127:64]
		// DEST[MAXVL-1:128] ← 0

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(
					16,
					il.And(
						16,
						ReadILOperand(il, xedd, addr, 1, 1, 16),
						il.ShiftLeft(16,
							il.Const(8, 0xffffffffffffffff),
							il.Const(1, 64))
					),
					il.LogicalShiftRight(
						16,
						ReadILOperand(il, xedd, addr, 2, 2, 16),
						il.Const(1, 64)
					)
				),
				16
			)
		);

		break;
	}

	case XED_ICLASS_MOVLHPS:
	{
		// MOVLHPS xmm1, xmm2
		// DEST[63:0] (Unmodified)
		// DEST[127:64] ← SRC[63:0]
		// DEST[MAXVL-1:128] (Unmodified)

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(
					16,
					ReadILOperand(il, xedd, addr, 0, 0, 8),
					il.ShiftLeft(
						16,
						ReadILOperand(il, xedd, addr, 1, 1, 8),
						il.Const(1, 64)
					)
				),
				16
			)
		);

		break;
	}

	case XED_ICLASS_VMOVLHPS:
	{
		// VMOVLHPS xmm1, xmm2, xmm3
		// DEST[63:0] ← SRC1[63:0]
		// DEST[127:64] ← SRC2[63:0]
		// DEST[MAXVL-1:128] ← 0

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(
					16,
					ReadILOperand(il, xedd, addr, 1, 1, 8),
					il.ShiftLeft(
						16,
						ReadILOperand(il, xedd, addr, 2, 2, 8),
						il.Const(1, 64)
					)
				),
				16
			)
		);

		break;
	}

	case XED_ICLASS_MOVSD_XMM:
		// SSE instruction MOVSD
		if (xed_operand_is_register(opTwo_name))
		{
			// movsd xmm, xmm
			// movsd mem, xmm
			// 64 bits at dst equals low part src xmm reg
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LowPart(8, il.Register(16, regTwo))));
		}
		else // movsd xmm, mem
		{
			// low part of dst xmm reg equals 64 bits from src
			// high part is zerod
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ZeroExtend(16,
						il.Load(8,
							GetILOperandMemoryAddress(il, xedd, addr, 1, 1)))));
		}
		break;

	case XED_ICLASS_REP_MOVSB:
	case XED_ICLASS_REP_MOVSW:
	case XED_ICLASS_REP_MOVSD:
	case XED_ICLASS_REP_MOVSQ:
	case XED_ICLASS_MOVSB:
	case XED_ICLASS_MOVSW:
	case XED_ICLASS_MOVSD:
	case XED_ICLASS_MOVSQ:
	{
		// Index and count registers are selected and stepped at the effective address width (0x67 narrows it).
		const size_t strSize = GetEffectiveAddressSize(xedd);
		size_t shift = 0;
		uint32_t intrinsic = INTRINSIC_XED_IFORM_REP_MOVSB;
		uint32_t srcReg = GetSourceIndexRegister(strSize);
		uint32_t dstReg = GetDestinationIndexRegister(strSize);
		size_t moveSize;
		switch (xedd_iClass)
		{
		case XED_ICLASS_REP_MOVSW:
		case XED_ICLASS_MOVSW:
			intrinsic = INTRINSIC_XED_IFORM_REP_MOVSW;
			moveSize = 2;
			shift = 1;
			break;
		case XED_ICLASS_REP_MOVSD:
		case XED_ICLASS_MOVSD:
			intrinsic = INTRINSIC_XED_IFORM_REP_MOVSD;
			moveSize = 4;
			shift = 2;
			break;
		case XED_ICLASS_REP_MOVSQ:
		case XED_ICLASS_MOVSQ:
			intrinsic = INTRINSIC_XED_IFORM_REP_MOVSQ;
			moveSize = 8;
			shift = 3;
			break;
		default:
			moveSize = 1;
			break;
		}

		// The memfill/memcpy intrinsics describe one ascending contiguous range, which cannot wrap at a narrower
		// effective address width; with 0x67 the loop below is lifted instead.
		if (xed_operand_values_has_real_rep(xed_decoded_inst_operands_const(xedd)) && strSize == addrSize)
		{
			ExprId numBytesExpr;
			if (shift)
				numBytesExpr = il.ShiftLeft(strSize, il.Register(strSize, GetCountRegister(strSize)), il.Const(strSize, shift));
			else
				numBytesExpr = il.Register(strSize, GetCountRegister(strSize));
			ExprId countExpr = il.Register(strSize, GetCountRegister(strSize));

			DirFlagIf(il,
				[&](){},
				[&]() // Direction flag 1
				{
					auto dstExpr = il.Sub(strSize, il.Register(strSize, dstReg), numBytesExpr);
					auto srcExpr = il.Sub(strSize, il.Register(strSize, srcReg), numBytesExpr);
					il.AddInstruction(il.Intrinsic(
						vector<RegisterOrFlag> { RegisterOrFlag::Register(dstReg), RegisterOrFlag::Register(srcReg), RegisterOrFlag::Register(GetCountRegister(strSize)) },
						intrinsic,
						vector<ExprId> { dstExpr, srcExpr, countExpr }
					));
				},
				[&]() // Direction flag 0
				{
					auto dstExpr = il.Register(strSize, dstReg);
					auto srcExpr = il.Register(strSize, srcReg);
					il.AddInstruction(il.Intrinsic(
						vector<RegisterOrFlag> { RegisterOrFlag::Register(dstReg), RegisterOrFlag::Register(srcReg), RegisterOrFlag::Register(GetCountRegister(strSize)) },
						intrinsic,
						vector<ExprId> { dstExpr, srcExpr, countExpr }
					));
				}
			);
			break;
		}

		Repeat(xedd, il, [&] (){
			DirFlagIf(il,
				[&](){}, // Pre check direction flag check
				[&]() // Direction flag true
				{
					il.AddInstruction(il.Store(moveSize, StringAddress(il, xedd, dstReg),
						il.Load(moveSize, StringAddress(il, xedd, srcReg))));

					il.AddInstruction(
						il.SetRegister(strSize,
							dstReg,
							il.Sub(strSize,
								il.Register(strSize, dstReg),
								il.Const(strSize, moveSize))));

					il.AddInstruction(
						il.SetRegister(strSize,
							srcReg,
							il.Sub(strSize,
								il.Register(strSize, srcReg),
								il.Const(strSize, moveSize))));
				},
				[&]() // Direction flag false
				{
					il.AddInstruction(
						il.Store(moveSize,
							StringAddress(il, xedd, dstReg),
							il.Load(moveSize,
								StringAddress(il, xedd, srcReg))));

					il.AddInstruction(
						il.SetRegister(strSize,
							dstReg,
							il.Add(strSize,
								il.Register(strSize, dstReg),
								il.Const(strSize, moveSize))));

					il.AddInstruction(
						il.SetRegister(strSize,
							srcReg,
							il.Add(strSize,
								il.Register(strSize, srcReg),
								il.Const(strSize, moveSize))));
				});
		});
		break;
	}
	case XED_ICLASS_MUL:
		switch (opOneLen)
		{
		case 1:
			il.AddInstruction(
				il.SetRegister(2,
					XED_REG_AX,
					il.MultDoublePrecUnsigned(1,
						il.Register(1, XED_REG_AL),
						ReadILOperand(il, xedd, addr, 0, 0),
					noFlags ? 0 : IL_FLAGWRITE_CO)));
			break;
		case 2:
			il.AddInstruction(
				il.SetRegisterSplit(2,
					XED_REG_DX,
					XED_REG_AX,
					il.MultDoublePrecUnsigned(2,
						il.Register(2, XED_REG_AX),
						ReadILOperand(il, xedd, addr, 0, 0),
					noFlags ? 0 : IL_FLAGWRITE_CO)));
			break;
		case 4:
			il.AddInstruction(
				il.SetRegisterSplit(4,
					XED_REG_EDX,
					XED_REG_EAX,
					il.MultDoublePrecUnsigned(4,
						il.Register(4, XED_REG_EAX),
						ReadILOperand(il, xedd, addr, 0, 0),
					noFlags ? 0 : IL_FLAGWRITE_CO)));
			break;
		case 8:
			il.AddInstruction(
				il.SetRegisterSplit(8,
					XED_REG_RDX,
					XED_REG_RAX,
					il.MultDoublePrecUnsigned(8,
						il.Register(8, XED_REG_RAX),
						ReadILOperand(il, xedd, addr, 0, 0),
					noFlags ? 0 : IL_FLAGWRITE_CO)));
			break;
		default:
			il.AddInstruction(il.Undefined());
			break;
		}
		break;

	case XED_ICLASS_NEG_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_NEG:
	{
		ExprId src;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			src = ReadILOperand(il, xedd, addr, 0, 0);
		}
		else
		{
			// new data destination
			src = ReadILOperand(il, xedd, addr, 1, 1);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Neg(opSize, src,
					noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_NOP:
	case XED_ICLASS_NOP2:
	case XED_ICLASS_NOP3:
	case XED_ICLASS_NOP4:
	case XED_ICLASS_NOP5:
	case XED_ICLASS_NOP6:
	case XED_ICLASS_NOP7:
	case XED_ICLASS_NOP8:
	case XED_ICLASS_NOP9:
	case XED_ICLASS_FNOP:
	case XED_ICLASS_FDISI8087_NOP:
	case XED_ICLASS_FENI8087_NOP:
	case XED_ICLASS_FSETPM287_NOP:

	case XED_ICLASS_PAUSE:

	case XED_ICLASS_PREFETCHNTA:
	case XED_ICLASS_PREFETCHT0:
	case XED_ICLASS_PREFETCHT1:
	case XED_ICLASS_PREFETCHT2:
	case XED_ICLASS_PREFETCHW:
	case XED_ICLASS_PREFETCHWT1:
	case XED_ICLASS_PREFETCH_EXCLUSIVE:
	case XED_ICLASS_PREFETCH_RESERVED:

	case XED_ICLASS_FWAIT:

	case XED_ICLASS_LFENCE:
	case XED_ICLASS_MFENCE:
	case XED_ICLASS_SFENCE:

	case XED_ICLASS_ENDBR32:
	case XED_ICLASS_ENDBR64:
		il.AddInstruction(il.Nop());
		break;

	case XED_ICLASS_NOT_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_NOT:
	{
		ExprId src;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			src = ReadILOperand(il, xedd, addr, 0, 0);
		}
		else
		{
			// new data destination
			src = ReadILOperand(il, xedd, addr, 1, 1);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Not(opSize, src)));
		break;
	}

	case XED_ICLASS_OR_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_OR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(opSize, left, right,
					noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}
	case XED_ICLASS_POR:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
			il.Or(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				ReadILOperand(il, xedd, addr, 1, 1),
			0))); // POR doesn't modify any flag
		break;
	case XED_ICLASS_VPOR:
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
			il.Or(opOneLen,
				ReadILOperand(il, xedd, addr, 1, 1),
				ReadILOperand(il, xedd, addr, 2, 2),
			0))); // VPOR doesn't modify flags
		break;

	case XED_ICLASS_POP2:
	case XED_ICLASS_POP2P:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Pop(8)));
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 1, 1,
				il.Pop(8)));
		break;

	case XED_ICLASS_POP:
	{
		const unsigned int stackAdjustment = xed_decoded_inst_get_memory_operand_length(xedd, 0);
		auto expr = il.Pop(stackAdjustment);
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			opOneLen == stackAdjustment ? expr :
				il.LowPart(opOneLen, expr)));
		break;
	}

	case XED_ICLASS_POPP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Pop(opOneLen)));
		break;

	case XED_ICLASS_POPA:
		il.AddInstruction(il.SetRegister(2, XED_REG_DI, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_SI, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_BP, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_SP, il.Add(2, il.Register(2, XED_REG_SP), il.Const(2, 2))));
		il.AddInstruction(il.SetRegister(2, XED_REG_BX, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_DX, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_CX, il.Pop(2)));
		il.AddInstruction(il.SetRegister(2, XED_REG_AX, il.Pop(2)));
		break;

	case XED_ICLASS_POPAD:
		il.AddInstruction(il.SetRegister(4, XED_REG_EDI, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_ESI, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_EBP, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_ESP, il.Add(4, il.Register(4, XED_REG_ESP), il.Const(4, 4))));
		il.AddInstruction(il.SetRegister(4, XED_REG_EBX, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_EDX, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_ECX, il.Pop(4)));
		il.AddInstruction(il.SetRegister(4, XED_REG_EAX, il.Pop(4)));
		break;

	case XED_ICLASS_POPF:
		il.AddInstruction(il.SetRegister(2, LLIL_TEMP(0), il.Pop(2)));
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_P, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 2))));
		il.AddInstruction(il.SetFlag(IL_FLAG_A, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 4))));
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 6))));
		il.AddInstruction(il.SetFlag(IL_FLAG_S, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 7))));
		il.AddInstruction(il.SetFlag(IL_FLAG_D, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 10))));
		il.AddInstruction(il.SetFlag(IL_FLAG_O, il.TestBit(2, il.Register(2, LLIL_TEMP(0)), il.Const(1, 11))));
		break;

	case XED_ICLASS_POPFD:
		il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), il.Pop(4)));
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_P, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 2))));
		il.AddInstruction(il.SetFlag(IL_FLAG_A, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 4))));
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 6))));
		il.AddInstruction(il.SetFlag(IL_FLAG_S, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 7))));
		il.AddInstruction(il.SetFlag(IL_FLAG_D, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 10))));
		il.AddInstruction(il.SetFlag(IL_FLAG_O, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 11))));
		break;

	case XED_ICLASS_POPFQ:
		il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), il.Pop(8)));
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_P, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 2))));
		il.AddInstruction(il.SetFlag(IL_FLAG_A, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 4))));
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 6))));
		il.AddInstruction(il.SetFlag(IL_FLAG_S, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 7))));
		il.AddInstruction(il.SetFlag(IL_FLAG_D, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 10))));
		il.AddInstruction(il.SetFlag(IL_FLAG_O, il.TestBit(8, il.Register(8, LLIL_TEMP(0)), il.Const(1, 11))));
		break;

	case XED_ICLASS_PUSHA:
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_AX)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_CX)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_DX)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_BX)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_SP)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_BP)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_SI)));
		il.AddInstruction(il.Push(2, il.Register(2, XED_REG_DI)));
		break;

	case XED_ICLASS_PUSHAD:
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_EAX)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_ECX)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_EDX)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_EBX)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_ESP)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_EBP)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_ESI)));
		il.AddInstruction(il.Push(4, il.Register(4, XED_REG_EDI)));
		break;

	case XED_ICLASS_PUSHF:
		il.AddInstruction(il.Push(2,
			il.Or(2, il.FlagBit(2, IL_FLAG_O, 11),
			il.Or(2, il.FlagBit(2, IL_FLAG_D, 10),
			il.Or(2, il.FlagBit(2, IL_FLAG_S, 7),
			il.Or(2, il.FlagBit(2, IL_FLAG_Z, 6),
			il.Or(2, il.FlagBit(2, IL_FLAG_A, 4),
			il.Or(2, il.FlagBit(2, IL_FLAG_P, 2),
						il.FlagBit(2, IL_FLAG_C, 0)))))))));
		break;

	case XED_ICLASS_PUSHFD:
		il.AddInstruction(il.Push(4,
			il.Or(4, il.FlagBit(4, IL_FLAG_O, 11),
			il.Or(4, il.FlagBit(4, IL_FLAG_D, 10),
			il.Or(4, il.FlagBit(4, IL_FLAG_S, 7),
			il.Or(4, il.FlagBit(4, IL_FLAG_Z, 6),
			il.Or(4, il.FlagBit(4, IL_FLAG_A, 4),
			il.Or(4, il.FlagBit(4, IL_FLAG_P, 2),
						il.FlagBit(4, IL_FLAG_C, 0)))))))));
		break;

	case XED_ICLASS_PUSHFQ:
		il.AddInstruction(
			il.Push(8,
				il.Or(8,
					il.FlagBit(8, IL_FLAG_O, 11),
					il.Or(8,
						il.FlagBit(8, IL_FLAG_D, 10),
						il.Or(8,
							il.FlagBit(8, IL_FLAG_S, 7),
							il.Or(8,
								il.FlagBit(8, IL_FLAG_Z, 6),
								il.Or(8,
									il.FlagBit(8, IL_FLAG_A, 4),
									il.Or(8,
										il.FlagBit(8, IL_FLAG_P, 2),
										il.FlagBit(8, IL_FLAG_C, 0)
									)
								)
							)
						)
					)
				)
			)
		);
		break;

	case XED_ICLASS_PUSH2:
	case XED_ICLASS_PUSH2P:
		il.AddInstruction(il.Push(8, ReadILOperand(il, xedd, addr, 0, 0)));
		il.AddInstruction(il.Push(8, ReadILOperand(il, xedd, addr, 1, 1)));
		break;

	case XED_ICLASS_PUSH:
	case XED_ICLASS_PUSHP:
	{
		// Whe the stack adjustment is different from the operand one size, zero-extend it. Note, a "push r16" in either
		// x86 or x64 pushes the 2-byte register onto the stack, and there is no need to extend. See
		// https://github.com/Vector35/binaryninja-api/issues/4028 and
		// https://stackoverflow.com/questions/43435764/64-bit-mode-does-not-support-32-bit-push-and-pop-instructions
		// for more details
		const unsigned int stackAdjustment = xed_decoded_inst_get_memory_operand_length(xedd, 0);
		auto expr = ReadILOperand(il, xedd, addr, 0, 0);
		il.AddInstruction(il.Push(stackAdjustment,
			opOneLen == stackAdjustment ? expr :
				il.ZeroExtend(stackAdjustment, expr)));
		break;
	}

	case XED_ICLASS_RCL:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t maskedImmediateCount = immediateOne & countMask;
		uint64_t effectiveImmediateCount = GetRotateCarryEffectiveCount(opSize, maskedImmediateCount);
		ExprId maskedCount = immediateCount ?
			il.Const(countSize, maskedImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		ExprId effectiveCount = immediateCount ? maskedCount :
			GetRotateCarryEffectiveCount(il, opSize, countSize, maskedCount);
		if (immediateCount)
			effectiveCount = il.Const(countSize, effectiveImmediateCount);
		if (immediateCount && effectiveImmediateCount == 0)
		{
			il.AddInstruction(il.Nop());
			break;
		}

		il.AddInstruction(il.SetRegister(opSize, LLIL_TEMP(0), left));
		if (noFlags)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateLeftCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
						il.Flag(IL_FLAG_C))));
		}
		else if (immediateCount)
		{
			uint32_t flagWriteType = (maskedImmediateCount == 1) ? IL_FLAGWRITE_CO : IL_FLAGWRITE_CUO;
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateLeftCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
						il.Flag(IL_FLAG_C), flagWriteType)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, singleBitCount, multiBitCount, done;
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, effectiveCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(il.SetRegister(1, LLIL_TEMP(1), il.BoolToInt(1, il.Flag(IL_FLAG_C))));
			ExprId oldCarry = il.CompareNotEqual(1, il.Register(1, LLIL_TEMP(1)), il.Const(1, 0));
			il.AddInstruction(il.If(
				il.CompareEqual(countSize, maskedCount, il.Const(countSize, 1)), singleBitCount, multiBitCount));
			il.MarkLabel(singleBitCount);
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
				il.RotateLeftCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), il.Const(countSize, 1),
					oldCarry, IL_FLAGWRITE_CO)));
			il.AddInstruction(il.Goto(done));
			il.MarkLabel(multiBitCount);
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
				il.RotateLeftCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
					oldCarry, IL_FLAGWRITE_CUO)));
			il.MarkLabel(done);
		}
		break;
	}
	case XED_ICLASS_RCR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t maskedImmediateCount = immediateOne & countMask;
		uint64_t effectiveImmediateCount = GetRotateCarryEffectiveCount(opSize, maskedImmediateCount);
		ExprId maskedCount = immediateCount ?
			il.Const(countSize, maskedImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		ExprId effectiveCount = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			GetRotateCarryEffectiveCount(il, opSize, countSize, maskedCount);
		if (immediateCount && effectiveImmediateCount == 0)
		{
			il.AddInstruction(il.Nop());
			break;
		}
		il.AddInstruction(il.SetRegister(opSize, LLIL_TEMP(0), left));
		if (noFlags)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateRightCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
						il.Flag(IL_FLAG_C))));
		}
		else
		{
			if (immediateCount)
			{
				uint32_t flagWriteType = (maskedImmediateCount == 1) ? IL_FLAGWRITE_CO : IL_FLAGWRITE_CUO;
				il.AddInstruction(
					WriteILOperand(il, xedd, addr, 0, 0,
						il.RotateRightCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
							il.Flag(IL_FLAG_C), flagWriteType)));
			}
			else
			{
				LowLevelILLabel nonZeroCount, singleBitCount, multiBitCount, done;
				il.AddInstruction(il.If(
					il.CompareNotEqual(countSize, effectiveCount, il.Const(countSize, 0)), nonZeroCount, done));
				il.MarkLabel(nonZeroCount);
				il.AddInstruction(il.If(
					il.CompareEqual(countSize, maskedCount, il.Const(countSize, 1)), singleBitCount, multiBitCount));
				il.MarkLabel(singleBitCount);
				il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateRightCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), il.Const(countSize, 1),
						il.Flag(IL_FLAG_C), IL_FLAGWRITE_CO)));
				il.AddInstruction(il.Goto(done));
				il.MarkLabel(multiBitCount);
				il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateRightCarry(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
						il.Flag(IL_FLAG_C), IL_FLAGWRITE_CUO)));
				il.MarkLabel(done);
			}
		}
		break;
	}

	case XED_ICLASS_RET_NEAR:
		if ((opOne_name != XED_OPERAND_IMM0) || (immediateOne == 0))
			il.AddInstruction(il.Return(il.Pop(addrSize)));
		else
		{
			il.AddInstruction(il.SetRegister(addrSize, LLIL_TEMP(0), il.Pop(addrSize)));
			il.AddInstruction(
				il.SetRegister(addrSize,
					GetStackPointer(addrSize),
					il.Add(addrSize,
						il.Register(addrSize, GetStackPointer(addrSize)),
						il.Const(addrSize, immediateOne))));

			il.AddInstruction(il.Return(il.Register(addrSize, LLIL_TEMP(0))));
		}
		break;

	case XED_ICLASS_ROL:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t maskedImmediateCount = immediateOne & countMask;
		ExprId maskedCount = immediateCount ?
			il.Const(countSize, maskedImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		if (immediateCount && (maskedImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		if (immediateCount || (noFlags &&
			(xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name))))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateLeft(opSize, left, maskedCount, noFlags ? 0 : IL_FLAGWRITE_CO)));
		}
		else if (!noFlags && (xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name)))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateLeft(opSize, left, maskedCount, IL_FLAGWRITE_CO)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, maskedCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
				il.RotateLeft(opSize, left, maskedCount, noFlags ? 0 : IL_FLAGWRITE_CO)));
			il.MarkLabel(done);
		}
		break;
	}
	case XED_ICLASS_ROR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t maskedImmediateCount = immediateOne & countMask;
		ExprId maskedCount = immediateCount ?
			il.Const(countSize, maskedImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		if (immediateCount && (maskedImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		if (immediateCount || (noFlags &&
			(xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name))))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateRight(opSize, left, maskedCount, noFlags ? 0 : IL_FLAGWRITE_CO)));
		}
		else if (!noFlags && (xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name)))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.RotateRight(opSize, left, maskedCount, IL_FLAGWRITE_CO)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, maskedCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
				il.RotateRight(opSize, left, maskedCount, noFlags ? 0 : IL_FLAGWRITE_CO)));
			il.MarkLabel(done);
		}
		break;
	}
	// there is no ROLX instruciton
	case XED_ICLASS_RORX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.RotateRight(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2)
				)));
		break;

	case XED_ICLASS_SAR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t effectiveImmediateCount = immediateOne & countMask;
		ExprId effectiveCount = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		if (immediateCount && (effectiveImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		if (noFlags)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ArithShiftRight(opSize, left, effectiveCount)));
		}
		else if (immediateCount)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ArithShiftRight(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else if (xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ArithShiftRight(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.SetRegister(opSize, LLIL_TEMP(0), left));
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, effectiveCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ArithShiftRight(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount,
						IL_FLAGWRITE_ALL)));
			il.MarkLabel(done);
		}
		break;
	}

	case XED_ICLASS_SARX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.ArithShiftRight(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2)
				)));
		break;

	case XED_ICLASS_SAHF:
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.TestBit(1, il.Register(1, XED_REG_AH), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_P, il.TestBit(1, il.Register(1, XED_REG_AH), il.Const(1, 2))));
		il.AddInstruction(il.SetFlag(IL_FLAG_A, il.TestBit(1, il.Register(1, XED_REG_AH), il.Const(1, 4))));
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.TestBit(1, il.Register(1, XED_REG_AH), il.Const(1, 6))));
		il.AddInstruction(il.SetFlag(IL_FLAG_S, il.TestBit(1, il.Register(1, XED_REG_AH), il.Const(1, 7))));
		break;

	case XED_ICLASS_SBB_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_SBB:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.SubBorrow(opSize, left, right,
					il.Flag(IL_FLAG_C), IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_REPE_SCASB:
	case XED_ICLASS_REPE_SCASD:
	case XED_ICLASS_REPE_SCASQ:
	case XED_ICLASS_REPE_SCASW:
	case XED_ICLASS_REPNE_SCASB:
	case XED_ICLASS_REPNE_SCASD:
	case XED_ICLASS_REPNE_SCASQ:
	case XED_ICLASS_REPNE_SCASW:
	case XED_ICLASS_SCASB:
	case XED_ICLASS_SCASW:
	case XED_ICLASS_SCASD:
	case XED_ICLASS_SCASQ:
	{
		// Index and count registers are selected and stepped at the effective address width (0x67 narrows it).
		const size_t strSize = GetEffectiveAddressSize(xedd);
		size_t searchSize;
		uint32_t cmpReg;
		uint32_t srcReg = GetDestinationIndexRegister(strSize);
		switch (xedd_iClass)
		{
		case XED_ICLASS_REPE_SCASW:
		case XED_ICLASS_REPNE_SCASW:
		case XED_ICLASS_SCASW:
			searchSize = 2;
			cmpReg = XED_REG_AX;
			break;
		case XED_ICLASS_REPE_SCASD:
		case XED_ICLASS_REPNE_SCASD:
		case XED_ICLASS_SCASD:
			searchSize = 4;
			cmpReg = XED_REG_EAX;
			break;
		case XED_ICLASS_REPE_SCASQ:
		case XED_ICLASS_REPNE_SCASQ:
		case XED_ICLASS_SCASQ:
			searchSize = 8;
			cmpReg = XED_REG_RAX;
			break;
		default:
			searchSize = 1;
			cmpReg = XED_REG_AL;
			break;
		}

		Repeat(xedd, il, [&]() {
			DirFlagIf(il, [&]()
			{
				(void)strSize;
				il.AddInstruction(il.Sub(searchSize, il.Register(searchSize, cmpReg), il.Load(searchSize, StringAddress(il, xedd, srcReg)), IL_FLAGWRITE_ALL));
			},
			[&] () // Direction flag is 1
			{
				il.AddInstruction(il.SetRegister(strSize, srcReg, il.Sub(strSize, il.Register(strSize, srcReg), il.Const(strSize, searchSize))));
			},
			[&] () // Direction flag is 0
			{
				il.AddInstruction(il.SetRegister(strSize, srcReg, il.Add(strSize, il.Register(strSize, srcReg), il.Const(strSize, searchSize))));
			});
		});
		break;
	}

	case XED_ICLASS_SETO:
	case XED_ICLASS_SETNO:
	case XED_ICLASS_SETB:
	case XED_ICLASS_SETNB:
	case XED_ICLASS_SETZ:
	case XED_ICLASS_SETNZ:
	case XED_ICLASS_SETBE:
	case XED_ICLASS_SETNBE:
	case XED_ICLASS_SETS:
	case XED_ICLASS_SETNS:
	case XED_ICLASS_SETP:
	case XED_ICLASS_SETNP:
	case XED_ICLASS_SETL:
	case XED_ICLASS_SETNL:
	case XED_ICLASS_SETLE:
	case XED_ICLASS_SETNLE:
	{
		ExprId flag;
		switch (xedd_iClass)
		{
		case XED_ICLASS_SETO:
			flag = il.Flag(IL_FLAG_O);
			break;
		case XED_ICLASS_SETNO:
			flag = il.Not(1, il.Flag(IL_FLAG_O));
			break;
		case XED_ICLASS_SETB:
			flag = il.Flag(IL_FLAG_C);
			break;

		case XED_ICLASS_SETNB:
			flag = il.FlagGroup(IL_FLAG_GROUP_GE);
			break;

		case XED_ICLASS_SETZ:
			flag = il.FlagGroup(IL_FLAG_GROUP_E);
			break;

		case XED_ICLASS_SETNZ:
			flag = il.FlagGroup(IL_FLAG_GROUP_NE);
			break;

		case XED_ICLASS_SETBE:
			flag = il.FlagGroup(IL_FLAG_GROUP_LE);
			break;

		case XED_ICLASS_SETNBE:
			flag = il.FlagGroup(IL_FLAG_GROUP_GT);
			break;

		case XED_ICLASS_SETS:
			flag = il.FlagCondition(LLFC_NEG);
			break;

		case XED_ICLASS_SETNS:
			flag = il.FlagCondition(LLFC_POS);
			break;

		case XED_ICLASS_SETP:
			flag = il.FlagGroup(IL_FLAG_GROUP_PE);
			break;

		case XED_ICLASS_SETNP:
			flag = il.FlagGroup(IL_FLAG_GROUP_PO);
			break;

		case XED_ICLASS_SETL:
			flag = il.FlagCondition(LLFC_SLT);
			break;

		case XED_ICLASS_SETNL:
			flag = il.FlagCondition(LLFC_SGE);
			break;

		case XED_ICLASS_SETLE:
			flag = il.FlagCondition(LLFC_SLE);
			break;

		case XED_ICLASS_SETNLE:
			flag = il.FlagCondition(LLFC_SGT);
			break;
		default:
			break;
		}

		if (zeroUpper && xed_operand_is_register(opOne_name))
			flag = il.ZeroExtend(8, flag);

		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, flag));
		break;
	}

	case XED_ICLASS_SHL:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t effectiveImmediateCount = immediateOne & countMask;
		ExprId effectiveCount = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		if (immediateCount && (effectiveImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		if (noFlags)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ShiftLeft(opSize, left, effectiveCount)));
		}
		else if (immediateCount)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ShiftLeft(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else if (xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ShiftLeft(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.SetRegister(opSize, LLIL_TEMP(0), left));
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, effectiveCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.ShiftLeft(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount, IL_FLAGWRITE_ALL)));
			il.MarkLabel(done);
		}
		break;
	}

	// This is imprecise since it does NOT move the last shifted bit into CF
	// the same problem also happens on SAR
	case XED_ICLASS_SHR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		size_t countSize = opTwoLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
			countSize = opTreLen;
		}

		uint64_t countMask = (opSize == 8) ? 0x3f : 0x1f;
		xed_operand_enum_t countOperand = newDataDestination ? opTre_name : opTwo_name;
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t effectiveImmediateCount = immediateOne & countMask;
		ExprId effectiveCount = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			il.And(countSize, right, il.Const(countSize, countMask));
		if (immediateCount && (effectiveImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		if (noFlags)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LogicalShiftRight(opSize, left, effectiveCount)));
		}
		else if (immediateCount)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LogicalShiftRight(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else if (xed_operand_is_register(opOne_name) || xed_operand_is_memory_addressing_register(opOne_name))
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LogicalShiftRight(opSize, left, effectiveCount, IL_FLAGWRITE_ALL)));
		}
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.SetRegister(opSize, LLIL_TEMP(0), left));
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, effectiveCount, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.LogicalShiftRight(opSize, il.Register(opSize, LLIL_TEMP(0)), effectiveCount, IL_FLAGWRITE_ALL)));
			il.MarkLabel(done);
		}
		break;
	}

	case XED_ICLASS_SHLX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.ShiftLeft(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2)
				)));
		break;

	case XED_ICLASS_SHRX:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.LogicalShiftRight(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2)
				)));
		break;

	case XED_ICLASS_SHLD:
	{
		// TODO: Might need to swap for new data?
		size_t opSize = opOneLen;
		size_t countSize = opTreLen;
		size_t mask = opSize == 8 ? 0x3f : 0x1f;

		// Shift left double: operand[0] = operand[0]:operand[1] << operand[3]
		// this since we can't easily operation on a combined register we do it like this
		// operand[0] = (operand[0] << operand[3]) | (operand[1] >> (63|32 - operand[3]))
		// One final caveat operand[3] must be masked with 63|32
		ExprId left, right, rawCount;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
			rawCount = ReadILOperand(il, xedd, addr, 2, 2);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			countSize = xed_decoded_inst_operand_length_bits(xedd, 3) / 8;
			rawCount = ReadILOperand(il, xedd, addr, 3, 3);
		}

		xed_operand_enum_t countOperand = xed_operand_name(xed_inst_operand(xi, newDataDestination ? 3 : 2));
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t effectiveImmediateCount = immediateOne & mask;
		ExprId count = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			il.And(countSize, rawCount, il.Const(countSize, mask));
		if (immediateCount && (effectiveImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		auto liftShld = [&]() {
			return WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(opSize,
					il.ShiftLeft(opSize, left, count, noFlags ? 0 : IL_FLAGWRITE_CO),
					il.LogicalShiftRight(opSize,
						right,
						il.Sub(countSize, il.Const(countSize, opSize * 8), count)),
					noFlags ? 0 : IL_FLAGWRITE_PAZS));
		};

		if (immediateCount)
			il.AddInstruction(liftShld());
		else
		{
			LowLevelILLabel nonZeroCount, done;
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, count, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(liftShld());
			il.MarkLabel(done);
		}
		break;
	}
	case XED_ICLASS_SHRD:
	{
		// TODO: Might need to swap for new data?
		size_t opSize = opOneLen;
		size_t countSize = opTreLen;
		size_t mask = opSize == 8 ? 0x3f : 0x1f;

		// Shift right double: operand[0] = operand[0]:operand[1] >> operand[3]
		// this since we can't easily operation on a combined register we do it like this
		// operand[0] = (operand[0] >> operand[3]) | (operand[1] << (63|31 - operand[3]))
		// One final caveat operand[3] must be masked with 63|31
		ExprId left, right, rawCount;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
			rawCount = ReadILOperand(il, xedd, addr, 2, 2);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			countSize = xed_decoded_inst_operand_length_bits(xedd, 3) / 8;
			rawCount = ReadILOperand(il, xedd, addr, 3, 3);
		}

		xed_operand_enum_t countOperand = xed_operand_name(xed_inst_operand(xi, newDataDestination ? 3 : 2));
		bool immediateCount = countOperand == XED_OPERAND_IMM0;
		uint64_t effectiveImmediateCount = immediateOne & mask;
		ExprId count = immediateCount ?
			il.Const(countSize, effectiveImmediateCount) :
			il.And(countSize, rawCount, il.Const(countSize, mask));
		if (immediateCount && (effectiveImmediateCount == 0))
		{
			il.AddInstruction(il.Nop());
			break;
		}

		auto liftShrd = [&](ExprId dest, ExprId shiftCount, uint32_t shiftFlagWrite, uint32_t resultFlagWrite) {
			return WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(opSize,
					il.LogicalShiftRight(opSize, dest, shiftCount, shiftFlagWrite),
					il.ShiftLeft(opSize, right, il.Sub(countSize, il.Const(countSize, opSize * 8), shiftCount)),
					resultFlagWrite));
		};

		if (noFlags)
			il.AddInstruction(liftShrd(left, count, 0, 0));
		else if (immediateCount)
		{
			uint32_t shiftFlagWrite = (effectiveImmediateCount == 1) ? IL_FLAGWRITE_C : IL_FLAGWRITE_CO;
			uint32_t resultFlagWrite = (effectiveImmediateCount == 1) ? IL_FLAGWRITE_SHRD1 : IL_FLAGWRITE_PAZS;
			il.AddInstruction(liftShrd(left, count, shiftFlagWrite, resultFlagWrite));
		}
		else
		{
			LowLevelILLabel nonZeroCount, singleBitCount, multiBitCount, done;
			il.AddInstruction(il.If(
				il.CompareNotEqual(countSize, count, il.Const(countSize, 0)), nonZeroCount, done));
			il.MarkLabel(nonZeroCount);
			il.AddInstruction(il.If(
				il.CompareEqual(countSize, count, il.Const(countSize, 1)), singleBitCount, multiBitCount));
			il.MarkLabel(singleBitCount);
			il.AddInstruction(liftShrd(left, il.Const(countSize, 1), IL_FLAGWRITE_C, IL_FLAGWRITE_SHRD1));
			il.AddInstruction(il.Goto(done));
			il.MarkLabel(multiBitCount);
			il.AddInstruction(liftShrd(left, count, IL_FLAGWRITE_CO, IL_FLAGWRITE_PAZS));
			il.MarkLabel(done);
		}
		break;
	}
	case XED_ICLASS_STOSB:
	case XED_ICLASS_STOSW:
	case XED_ICLASS_STOSD:
	case XED_ICLASS_STOSQ:
	case XED_ICLASS_REP_STOSB:
	case XED_ICLASS_REP_STOSW:
	case XED_ICLASS_REP_STOSD:
	case XED_ICLASS_REP_STOSQ:
	{
		// Index and count registers are selected and stepped at the effective address width (0x67 narrows it).
		const size_t strSize = GetEffectiveAddressSize(xedd);
		size_t shift = 0;
		uint32_t intrinsic = INTRINSIC_XED_IFORM_REP_STOSB;
		size_t moveSize = 1;
		ExprId moveReg = 0;
		uint32_t ilDestReg = GetDestinationIndexRegister(strSize);
		switch (xedd_iClass)
		{
		case XED_ICLASS_STOSB:
		case XED_ICLASS_REP_STOSB:
			intrinsic = INTRINSIC_XED_IFORM_REP_STOSB;
			moveSize = 1; moveReg = il.Register(moveSize, XED_REG_AL);
			shift = 0;
			break;
		case XED_ICLASS_STOSW:
		case XED_ICLASS_REP_STOSW:
			intrinsic = INTRINSIC_XED_IFORM_REP_STOSW;
			moveSize = 2; moveReg = il.Register(moveSize, XED_REG_AX);
			shift = 1;
			break;
		case XED_ICLASS_STOSD:
		case XED_ICLASS_REP_STOSD:
			intrinsic = INTRINSIC_XED_IFORM_REP_STOSD;
			moveSize = 4; moveReg = il.Register(moveSize, XED_REG_EAX);
			shift = 2;
			break;
		case XED_ICLASS_STOSQ:
		case XED_ICLASS_REP_STOSQ:
			intrinsic = INTRINSIC_XED_IFORM_REP_STOSQ;
			moveSize = 8; moveReg = il.Register(moveSize, XED_REG_RAX);
			shift = 3;
			break;
		default: break;
		}

		// The memfill/memcpy intrinsics describe one ascending contiguous range, which cannot wrap at a narrower
		// effective address width; with 0x67 the loop below is lifted instead.
		if (xed_operand_values_has_real_rep(xed_decoded_inst_operands_const(xedd)) && strSize == addrSize)
		{
			ExprId numBytesExpr;
			if (shift)
				numBytesExpr = il.ShiftLeft(strSize, il.Register(strSize, GetCountRegister(strSize)), il.Const(strSize, shift));
			else
				numBytesExpr = il.Register(strSize, GetCountRegister(strSize));
			ExprId countExpr = il.Register(strSize, GetCountRegister(strSize));
			DirFlagIf(il,
				[&](){},
				[&]() // Direction flag 1
				{
					// The intrinsic fills count elements upward from its first operand. Going backward the
					// stores are at D, D - E, ..., D - (count - 1) * E, so the lowest element starts at
					// D - count * E + E, not D - count * E. With count == 0 nothing is written. The ascending
					// intrinsic gives the footprint; it cannot express the descending write order.
					il.AddInstruction(il.Intrinsic(
						vector<RegisterOrFlag> { RegisterOrFlag::Register(ilDestReg), RegisterOrFlag::Register(GetCountRegister(strSize)) },
						intrinsic,
						vector<ExprId> { il.Add(strSize, il.Sub(strSize, il.Register(strSize, ilDestReg), numBytesExpr),
							il.Const(strSize, moveSize)), moveReg, countExpr }
					));
				},
				[&]() // Direction flag 0
				{
					il.AddInstruction(il.Intrinsic(
						vector<RegisterOrFlag> { RegisterOrFlag::Register(ilDestReg), RegisterOrFlag::Register(GetCountRegister(strSize)) },
						intrinsic,
						vector<ExprId> { il.Register(strSize, ilDestReg), moveReg, countExpr }
					));
				}
			);
			break;
		}

		Repeat(xedd, il, [&](){
			DirFlagIf(il,
				[&](){},
				[&]() // Direction flag 1
				{
					il.AddInstruction(
						il.Store(moveSize,
							StringAddress(il, xedd, ilDestReg),
							moveReg));

					il.AddInstruction(
						il.SetRegister(strSize,
							ilDestReg,
							il.Sub(strSize,
								il.Register(strSize, ilDestReg),
								il.Const(strSize, moveSize))));
				},
				[&]() // Direction flag 0
				{
					il.AddInstruction(
						il.Store(moveSize,
							StringAddress(il, xedd, ilDestReg),
							moveReg));

					il.AddInstruction(
						il.SetRegister(strSize,
							ilDestReg,
							il.Add(strSize,
								il.Register(strSize, ilDestReg),
								il.Const(strSize, moveSize))));
				}
			);
		});
		break;
	}

	case XED_ICLASS_STC:
		il.AddInstruction(il.SetFlag(IL_FLAG_C, il.Const(1, 1)));
		break;

	case XED_ICLASS_STD:
		il.AddInstruction(il.SetFlag(IL_FLAG_D, il.Const(1, 1)));
		break;

	case XED_ICLASS_SUB_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_SUB:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Sub(opSize, left, right,
					noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_TEST:
	case XED_ICLASS_CTESTT:
		il.AddInstruction(
			il.And(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				ReadILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_ALL));
		break;

	case XED_ICLASS_PTEST:
	case XED_ICLASS_VPTEST:
		il.AddInstruction(
			il.And(opOneLen,
				ReadILOperand(il, xedd, addr, 0, 0),
				ReadILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_PTEST));
		break;

	case XED_ICLASS_CTESTO:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_O));
		break;

	case XED_ICLASS_CTESTNO:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_NO));
		break;

	case XED_ICLASS_CTESTB:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_LT));
		break;

	case XED_ICLASS_CTESTNB:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_GE));
		break;

	case XED_ICLASS_CTESTZ:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_E));
		break;

	case XED_ICLASS_CTESTNZ:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_NE));
		break;

	case XED_ICLASS_CTESTBE:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_LE));
		break;

	case XED_ICLASS_CTESTNBE:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagGroup(IL_FLAG_GROUP_GT));
		break;

	case XED_ICLASS_CTESTS:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_NEG));
		break;

	case XED_ICLASS_CTESTNS:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_POS));
		break;

	case XED_ICLASS_CTESTL:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SLT));
		break;

	case XED_ICLASS_CTESTNL:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SGE));
		break;

	case XED_ICLASS_CTESTLE:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SLE));
		break;

	case XED_ICLASS_CTESTNLE:
		ConditionalTest(addr, xedd, il, opOneLen, il.FlagCondition(LLFC_SGT));
		break;

	case XED_ICLASS_CTESTF:
		AssignEvexDfv(xedd, il);
		break;

	case XED_ICLASS_XCHG:
		il.AddInstruction(il.SetRegister(opOneLen, LLIL_TEMP(0), ReadILOperand(il, xedd, addr, 0, 0)));
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, ReadILOperand(il, xedd, addr, 1, 1)));
		il.AddInstruction(WriteILOperand(il, xedd, addr, 1, 1, il.Register(opOneLen, LLIL_TEMP(0))));
		break;

	case XED_ICLASS_CMPXCHG:
	case XED_ICLASS_CMPXCHG_LOCK:
	{
		LowLevelILLabel trueLabel, falseLabel, doneLabel;
		size_t cmpGranularity = xed_decoded_inst_operand_element_size_bits(xedd, 0) / 8;
		xed_reg_enum_t cmpReg = xed_decoded_inst_get_reg(xedd, opTre_name);

		il.AddInstruction(
			il.If(
				il.CompareEqual(
					cmpGranularity,
					il.Register(cmpGranularity, cmpReg),
					ReadILOperand(il, xedd, addr, 0, 0)
				), trueLabel, falseLabel
			)
		);

		il.MarkLabel(trueLabel);

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				ReadILOperand(il, xedd, addr, 1, 1)
			)
		);
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.Const(1, 1)));

		il.AddInstruction(il.Goto(doneLabel));

		il.MarkLabel(falseLabel);

		il.AddInstruction(
			il.SetRegister(
				cmpGranularity, cmpReg,
				ReadILOperand(il, xedd, addr, 0, 0)
			)
		);
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.Const(1, 0)));

		il.MarkLabel(doneLabel);

		break;
	}

	case XED_ICLASS_CMPXCHG8B:
	case XED_ICLASS_CMPXCHG8B_LOCK:
	case XED_ICLASS_CMPXCHG16B:
	case XED_ICLASS_CMPXCHG16B_LOCK:
	{
	// assembly: cmpxchg8b qword [rdi]
	// $ ./xed-ex1 0fc70f
	// Attempting to decode: 0f c7 0f
	// iclass CMPXCHG8B	category SEMAPHORE	ISA-extension BASE	ISA-set PENTIUMREAL
	// instruction-length 3
	// operand-width 32
	// Operands
	// #   TYPE               DETAILS        VIS  RW       OC2 BITS BYTES NELEM ELEMSZ   ELEMTYPE   REGCLASS
	// #   ====               =======        ===  ==       === ==== ===== ===== ======   ========   ========
	// 0   MEM0           (see below)   EXPLICIT RCW         Q   64     8     1     64        INT    INVALID
	// 1   REG0              REG0=EDX SUPPRESSED RCW         D   32     4     1     32        INT        GPR
	// 2   REG1              REG1=EAX SUPPRESSED RCW         D   32     4     1     32        INT        GPR
	// 3   REG2              REG2=ECX SUPPRESSED   R         D   32     4     1     32        INT        GPR
	// 4   REG3              REG3=EBX SUPPRESSED   R         D   32     4     1     32        INT        GPR
	// 5   REG4           REG4=EFLAGS SUPPRESSED   W         Y   32     4     1     32        INT      FLAGS
	// Memory Operands
	//   0    read written SEG= DS BASE= EDI/GPR  ASZ0=32
	//   MemopBytes = 8

		LowLevelILLabel trueLabel, falseLabel, doneLabel;
		size_t cmpGranularity = xed_decoded_inst_operand_element_size_bits(xedd, 1) / 8 * 2;

		xed_reg_enum_t cmpRegHigh = xed_decoded_inst_get_reg(xedd, opTwo_name);
		xed_reg_enum_t cmpRegLow = xed_decoded_inst_get_reg(xedd, opTre_name);

		const xed_operand_t* const    opFour = xed_inst_operand(xi, 3);
		const xed_operand_enum_t opFour_name = xed_operand_name(opFour);
		xed_reg_enum_t resultRegHigh = xed_decoded_inst_get_reg(xedd, opFour_name);

		const xed_operand_t* const    opFive = xed_inst_operand(xi, 4);
		const xed_operand_enum_t opFive_name = xed_operand_name(opFive);
		xed_reg_enum_t resultRegLow = xed_decoded_inst_get_reg(xedd, opFive_name);

		il.AddInstruction(
			il.If(
				il.CompareEqual(
					cmpGranularity,
					il.RegisterSplit(cmpGranularity / 2, cmpRegHigh, cmpRegLow),
					ReadILOperand(il, xedd, addr, 0, 0)
				),
				trueLabel, falseLabel
			)
		);

		il.MarkLabel(trueLabel);

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.RegisterSplit(cmpGranularity / 2, resultRegHigh, resultRegLow)
			)
		);
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.Const(1, 1)));

		il.AddInstruction(il.Goto(doneLabel));

		il.MarkLabel(falseLabel);

		il.AddInstruction(
			il.SetRegisterSplit(cmpGranularity / 2, cmpRegHigh, cmpRegLow,
				ReadILOperand(il, xedd, addr, 0, 0)
			)
		);
		il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.Const(1, 0)));

		il.MarkLabel(doneLabel);

		break;
	}
	case XED_ICLASS_PCMPEQB:
	case XED_ICLASS_PCMPEQW:
	case XED_ICLASS_PCMPEQD:
		// Comparing a register with itself sets every lane to all ones
		if (xed_operand_is_register(opTwo_name) && (regOne == regTwo))
		{
			// Const carries at most 64 bits; complement zero at the full width
			// so the 128-bit XMM form also sets its upper 64 bits.
			il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
				il.Not(opOneLen, il.Const(opOneLen, 0))));
		}
		else
		{
			LiftAsIntrinsic();
		}
		break;
	case XED_ICLASS_XORPD:
	case XED_ICLASS_XORPS:
	case XED_ICLASS_PXOR:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Xor(opOneLen,
					ReadILOperand(il, xedd, addr, 0, 0),
					ReadILOperand(il, xedd, addr, 1, 1),
					0)));
		break;
	case XED_ICLASS_XOR_LOCK: // TODO: Handle lock prefix
	case XED_ICLASS_XOR:
	{
		ExprId left, right;
		size_t opSize = opOneLen;
		if (!newDataDestination)
		{
			// nothing special
			left = ReadILOperand(il, xedd, addr, 0, 0);
			right = ReadILOperand(il, xedd, addr, 1, 1);
		}
		else
		{
			// new data destination
			left = ReadILOperand(il, xedd, addr, 1, 1);
			right = ReadILOperand(il, xedd, addr, 2, 2);
			opSize = opTwoLen;
		}

		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Xor(opSize, left, right,
					noFlags ? 0 : IL_FLAGWRITE_ALL)));
		break;
	}

	case XED_ICLASS_VPXOR:
		if (xed_classify_avx512(xedd))
		{
			LiftAsIntrinsic();
			break;
		}
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Xor(opOneLen,
					ReadILOperand(il, xedd, addr, 1, 1),
					ReadILOperand(il, xedd, addr, 2, 2),
				0)));
		break;

	case XED_ICLASS_XADD:
	case XED_ICLASS_XADD_LOCK:
		il.AddInstruction(
			il.SetRegister(opOneLen, LLIL_TEMP(0),
				il.Add(opOneLen,
					ReadILOperand(il, xedd, addr, 0, 0),
					ReadILOperand(il, xedd, addr, 1, 1),
				IL_FLAGWRITE_ALL)));
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 1, 1, ReadILOperand(il, xedd, addr, 0, 0)));
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0, il.Register(opOneLen, LLIL_TEMP(0))));
		break;
	case XED_ICLASS_JMP_FAR:
	case XED_ICLASS_RET_FAR:
	case XED_ICLASS_IRET:
	case XED_ICLASS_IRETD:
	case XED_ICLASS_IRETQ:
		il.AddInstruction(il.Undefined());
		return false;

	case XED_ICLASS_UD2:
		il.AddInstruction(il.Trap(TRAP_ILL));
		return false;

	case XED_ICLASS_SYSCALL:
	case XED_ICLASS_SYSENTER:
		il.AddInstruction(il.SystemCall());
		break;

	case XED_ICLASS_SYSEXIT:
	case XED_ICLASS_HLT:
		il.AddInstruction(il.Trap(TRAP_GPF));
		return false;

	case XED_ICLASS_SYSRET:
		il.AddInstruction(il.Return(il.Register(addrSize, XED_REG_ECX)));
		break;

	case XED_ICLASS_SYSRET64:
	case XED_ICLASS_SYSRET_AMD:
		il.AddInstruction(il.Return(il.Register(addrSize, XED_REG_RCX)));
		break;

	case XED_ICLASS_FLD:
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				ReadFloatILOperand(il, xedd, addr, 1, 1)));
		break;

	case XED_ICLASS_FILD:
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.IntToFloat(10,
					ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDZ:
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.IntToFloat(10, il.Const(4, 0)),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLD1:
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.IntToFloat(10, il.Const(4, 1)),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDPI:
		// Load 66-bit precision constant with two 33-bit components
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.FloatAdd(10,
					il.FloatConvert(10, il.FloatConstRaw(8, 0x400921fb54400000LL)),
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3de0b4611a600000LL))),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDL2T:
		// Load 66-bit precision constant with two 33-bit components
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.FloatAdd(10,
					il.FloatConvert(10, il.FloatConstRaw(8, 0x400a934f09700000LL)),
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3df346e2bf900000LL))),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDL2E:
		// Load 66-bit precision constant with two 33-bit components
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.FloatAdd(10,
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3ff7154765200000LL)),
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3de705fc2ee00000LL))),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDLG2:
		// Load 66-bit precision constant with two 33-bit components
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.FloatAdd(10,
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3fd3441350900000LL)),
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3dcef3fde6200000LL))),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FLDLN2:
		// Load 66-bit precision constant with two 33-bit components
		il.AddInstruction(
			il.RegisterStackPush(10,
				REG_STACK_X87,
				il.FloatAdd(10,
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3fe62e42fef00000LL)),
					il.FloatConvert(10, il.FloatConstRaw(8, 0x3dd473de6af00000LL))),
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FST:
		if (opOneLen != 10)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.FloatConvert(opOneLen,
						il.Register(10, XED_REG_ST0),
					IL_FLAGWRITE_X87RND)));
		}
		else
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.Register(10, XED_REG_ST0)));
		}
		break;

	case XED_ICLASS_FSTP:
		if (opOneLen != 10)
		{
			il.AddInstruction(
				WriteILOperand(il, xedd, addr, 0, 0,
					il.FloatConvert(opOneLen,
						il.RegisterStackPop(10, REG_STACK_X87),
					IL_FLAGWRITE_X87RND)));
		}
		else
		{
			il.AddInstruction(
					WriteILOperand(il, xedd, addr, 0, 0,
						il.RegisterStackPop(10, REG_STACK_X87, IL_FLAGWRITE_X87C1Z)));
		}
		break;

	case XED_ICLASS_FIST:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatToInt(opOneLen,
					il.Register(10, XED_REG_ST0),
				IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FISTP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatToInt(opOneLen,
					il.RegisterStackPop(10, REG_STACK_X87),
				IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FISTTP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatToInt(opOneLen,
						il.RegisterStackPop(10, REG_STACK_X87),
						IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FADD:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatAdd(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FADDP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatAdd(10,
					ReadFloatILOperand(il, xedd, addr, 0, 0),
					ReadFloatILOperand(il, xedd, addr, 1, 1),
				IL_FLAGWRITE_X87RND)));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(
			il.SetRegister(2,
				REG_X87_TOP,
				il.Add(2,
					il.Register(2, REG_X87_TOP),
					il.Const(2, 1))));
		break;

	case XED_ICLASS_FIADD:
		il.AddInstruction(
			il.SetRegister(10, XED_REG_ST0,
				il.FloatAdd(10,
					il.Register(10, XED_REG_ST0),
					il.IntToFloat(10,
						ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FSUB:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FSUBP:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FISUB:
		il.AddInstruction(il.SetRegister(10, XED_REG_ST0,
			il.FloatSub(10,
				il.Register(10, XED_REG_ST0),
				il.IntToFloat(10, ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FSUBR:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatSub(10,
				ReadFloatILOperand(il, xedd, addr, 1, 1),
				ReadFloatILOperand(il, xedd, addr, 0, 0),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FSUBRP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatSub(10,
					ReadFloatILOperand(il, xedd, addr, 1, 1),
					ReadFloatILOperand(il, xedd, addr, 0, 0),
			IL_FLAGWRITE_X87RND)));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FISUBR:
		il.AddInstruction(
			il.SetRegister(10,
			  XED_REG_ST0,
					il.FloatSub(10,
						il.IntToFloat(10,
							ReadILOperand(il, xedd, addr, 1, 1)),
						il.Register(10, XED_REG_ST0),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FMUL:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FMULP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatMult(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FIMUL:
		il.AddInstruction(
			il.SetRegister(10, XED_REG_ST0,
				il.FloatMult(10,
					il.Register(10, XED_REG_ST0),
					il.IntToFloat(10,
						ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FDIV:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FDIVP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatDiv(10,
					ReadFloatILOperand(il, xedd, addr, 0, 0),
					ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87RND)));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FIDIV:
		il.AddInstruction(
			il.SetRegister(10, XED_REG_ST0,
			il.FloatDiv(10,
				il.Register(10, XED_REG_ST0),
				il.IntToFloat(10,
					ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FDIVR:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
			il.FloatDiv(10,
				ReadFloatILOperand(il, xedd, addr, 1, 1),
				ReadFloatILOperand(il, xedd, addr, 0, 0),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FDIVRP:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.FloatDiv(10,
					ReadFloatILOperand(il, xedd, addr, 1, 1),
					il.Register(10, XED_REG_ST0))));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FIDIVR:
		il.AddInstruction(
			il.SetRegister(10, XED_REG_ST0,
				il.FloatDiv(10,
					il.IntToFloat(10,
						ReadILOperand(il, xedd, addr, 1, 1)),
						il.Register(10, XED_REG_ST0),
			IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FABS:
		il.AddInstruction(il.SetRegister(10, XED_REG_ST0, il.FloatAbs(10, il.Register(10, XED_REG_ST0), IL_FLAGWRITE_X87C1Z)));
		break;

	case XED_ICLASS_FCHS:
		il.AddInstruction(il.SetRegister(10, XED_REG_ST0, il.FloatNeg(10, il.Register(10, XED_REG_ST0), IL_FLAGWRITE_X87C1Z)));
		break;

	case XED_ICLASS_FDECSTP:
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Sub(2, il.Register(2, REG_X87_TOP), il.Const(2, 1),
			IL_FLAGWRITE_X87C1Z)));
		break;

	case XED_ICLASS_FINCSTP:
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1),
			IL_FLAGWRITE_X87C1Z)));
		break;

	case XED_ICLASS_FFREE:
		il.AddInstruction(il.RegisterStackFreeReg(regOne));
		break;

	case XED_ICLASS_EMMS:
		for (uint32_t i = 0; i < 8; i++)
			il.AddInstruction(il.RegisterStackFreeReg(REG_X87_r(i)));
		break;

	case XED_ICLASS_FNINIT:
		for (uint32_t i = 0; i < 8; i++)
			il.AddInstruction(il.RegisterStackFreeReg(REG_X87_r(i)));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Const(2, 0)));
		break;

	case XED_ICLASS_FSQRT:
		il.AddInstruction(il.SetRegister(10, XED_REG_ST0, il.FloatSqrt(10, il.Register(10, XED_REG_ST0), IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FXCH:
		il.AddInstruction(il.SetRegister(10, LLIL_TEMP(0), ReadFloatILOperand(il, xedd, addr, 0, 0), IL_FLAGWRITE_X87C1Z));
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0, ReadFloatILOperand(il, xedd, addr, 1, 1)));
		il.AddInstruction(WriteILOperand(il, xedd, addr, 1, 1, il.Register(10, LLIL_TEMP(0))));
		break;

	case XED_ICLASS_VUCOMISS:
	case XED_ICLASS_UCOMISS:
	case XED_ICLASS_COMISS:
		il.AddInstruction(
			il.FloatSub(4,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 4),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 4),
			IL_FLAGWRITE_VCOMI));
		break;

	case XED_ICLASS_VUCOMISD:
	case XED_ICLASS_UCOMISD:
	case XED_ICLASS_COMISD:
		il.AddInstruction(
			il.FloatSub(8,
				ReadFloatILOperand(il, xedd, addr, 0, 0, 8),
				ReadFloatILOperand(il, xedd, addr, 1, 1, 8),
			IL_FLAGWRITE_VCOMI));
		break;

	case XED_ICLASS_FCOMI:
	case XED_ICLASS_FUCOMI:
		il.AddInstruction(
			il.FloatSub(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87COMI));
		break;

	case XED_ICLASS_FCOMIP:
	case XED_ICLASS_FUCOMIP:
		il.AddInstruction(
			il.FloatSub(10,
				ReadFloatILOperand(il, xedd, addr, 0, 0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87COMI));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FCOM:
	case XED_ICLASS_FUCOM:
		il.AddInstruction(
			il.FloatSub(10,
				il.Register(10, XED_REG_ST0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87COM));
		break;

	case XED_ICLASS_FICOM:
		il.AddInstruction(
			il.FloatSub(10,
				il.Register(10, XED_REG_ST0),
				il.IntToFloat(10,
					ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87COM));
		break;

	case XED_ICLASS_FCOMP:
	case XED_ICLASS_FUCOMP:
		il.AddInstruction(
			il.FloatSub(10,
				il.Register(10, XED_REG_ST0),
				ReadFloatILOperand(il, xedd, addr, 1, 1),
			IL_FLAGWRITE_X87COM));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FICOMP:
		il.AddInstruction(
			il.FloatSub(10,
				il.Register(10, XED_REG_ST0),
				il.IntToFloat(10,
					ReadILOperand(il, xedd, addr, 1, 1)),
			IL_FLAGWRITE_X87COM));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FCOMPP:
	case XED_ICLASS_FUCOMPP:
		il.AddInstruction(il.FloatSub(10, il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1),
			IL_FLAGWRITE_X87COM));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST1));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 2))));
		break;

	case XED_ICLASS_FTST:
		il.AddInstruction(il.FloatSub(10, il.Register(10, XED_REG_ST0),
			il.IntToFloat(10, il.Const(4, 0)), IL_FLAGWRITE_X87COM));
		break;

	case XED_ICLASS_FNSTSW:
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Or(2,
					il.FlagBit(2, IL_FLAG_C0, 8),
					il.Or(2,
						il.FlagBit(2, IL_FLAG_C1, 9),
						il.Or(2,
							il.FlagBit(2, IL_FLAG_C2, 10),
							il.Or(2,
								il.FlagBit(2, IL_FLAG_C3, 14),
								il.ShiftLeft(2,
									il.And(2,
										il.Register(2, REG_X87_TOP),
										il.Const(2, 7)),
									il.Const(2, 11))))))));
		break;

	case XED_ICLASS_F2XM1:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0), RegisterOrFlag::Flag(IL_FLAG_C1)},
			INTRINSIC_F2XM1, vector<ExprId> { il.Register(10, XED_REG_ST0) }, IL_FLAGWRITE_X87RND));
		break;

	case XED_ICLASS_FBLD:
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Sub(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0), RegisterOrFlag::Flag(IL_FLAG_C1) },
			INTRINSIC_FBLD, vector<ExprId> { ReadILOperand(il, xedd, addr, 1, 1) }, IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FBSTP:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(LLIL_TEMP(0)) },
			INTRINSIC_FBST, vector<ExprId> { il.Register(10, XED_REG_ST0) }, IL_FLAGWRITE_X87RND));
		il.AddInstruction(
			WriteILOperand(il, xedd, addr, 0, 0,
				il.Register(10, LLIL_TEMP(0))));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FSIN:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Flag(IL_FLAG_C1), RegisterOrFlag::Flag(IL_FLAG_C2) }, INTRINSIC_FSIN, vector<ExprId> { il.Register(10, XED_REG_ST0) },
			IL_FLAGWRITE_X87RND));
		break;

	case XED_ICLASS_FCOS:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Flag(IL_FLAG_C1), RegisterOrFlag::Flag(IL_FLAG_C2) }, INTRINSIC_FCOS, vector<ExprId> { il.Register(10, XED_REG_ST0) },
			IL_FLAGWRITE_X87RND));
		break;

	case XED_ICLASS_FSINCOS:
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Sub(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST1),
			RegisterOrFlag::Register(XED_REG_ST0), RegisterOrFlag::Flag(IL_FLAG_C1), RegisterOrFlag::Flag(IL_FLAG_C2) }, INTRINSIC_FSINCOS,
			vector<ExprId> { il.Register(10, XED_REG_ST1) }, IL_FLAGWRITE_X87RND));
		break;

	case XED_ICLASS_FPATAN:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST1), RegisterOrFlag::Flag(IL_FLAG_C1) },
			INTRINSIC_FPATAN, vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) }, IL_FLAGWRITE_X87RND));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FPREM:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Flag(IL_FLAG_C2), RegisterOrFlag::Register(LLIL_TEMP(0)) }, INTRINSIC_FPREM,
			vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) }));
		il.AddInstruction(il.If(il.Flag(IL_FLAG_C2), doneLabel, falseLabel));
		il.MarkLabel(falseLabel);
		il.AddInstruction(il.SetFlag(IL_FLAG_C0, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 4)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_C1, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 1)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_C3, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 2)), il.Const(1, 0))));
		il.AddInstruction(il.Goto(doneLabel));
		il.MarkLabel(doneLabel);
		break;

	case XED_ICLASS_FPREM1:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Flag(IL_FLAG_C2), RegisterOrFlag::Register(LLIL_TEMP(0)) }, INTRINSIC_FPREM1,
			vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) }));
		il.AddInstruction(il.If(il.Flag(IL_FLAG_C2), doneLabel, falseLabel));
		il.MarkLabel(falseLabel);
		il.AddInstruction(il.SetFlag(IL_FLAG_C0, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 4)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_C1, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 1)), il.Const(1, 0))));
		il.AddInstruction(il.SetFlag(IL_FLAG_C3, il.CompareNotEqual(1,
			il.And(1, il.Register(1, LLIL_TEMP(0)), il.Const(1, 2)), il.Const(1, 0))));
		il.AddInstruction(il.Goto(doneLabel));
		il.MarkLabel(doneLabel);
		break;

	case XED_ICLASS_FPTAN:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Flag(IL_FLAG_C1), RegisterOrFlag::Flag(IL_FLAG_C2) }, INTRINSIC_FPTAN, vector<ExprId> { il.Register(10, XED_REG_ST0) },
			IL_FLAGWRITE_X87RND));
		il.AddInstruction(il.If(il.Flag(IL_FLAG_C2), doneLabel, falseLabel));
		il.MarkLabel(falseLabel);
		il.AddInstruction(il.RegisterStackPush(10, REG_STACK_X87, il.IntToFloat(10, il.Const(4, 1))));
		il.AddInstruction(il.Goto(doneLabel));
		il.MarkLabel(doneLabel);
		break;

	case XED_ICLASS_FRNDINT:
		il.AddInstruction(il.SetRegister(10, XED_REG_ST0, il.RoundToInt(10, il.Register(10, XED_REG_ST0), IL_FLAGWRITE_X87RND)));
		break;

	case XED_ICLASS_FSCALE:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0), RegisterOrFlag::Flag(IL_FLAG_C1) },
			INTRINSIC_FSCALE, vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) },
			IL_FLAGWRITE_X87RND));
		break;

	case XED_ICLASS_FXAM:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Flag(IL_FLAG_C0),
			RegisterOrFlag::Flag(IL_FLAG_C1), RegisterOrFlag::Flag(IL_FLAG_C2), RegisterOrFlag::Flag(IL_FLAG_C3) },
			INTRINSIC_FXAM, vector<ExprId> { il.Register(10, XED_REG_ST0) }));
		break;

	case XED_ICLASS_FXTRACT:
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Sub(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST0),
			RegisterOrFlag::Register(XED_REG_ST1) }, INTRINSIC_FXTRACT, vector<ExprId> { il.Register(10, XED_REG_ST1) },
			IL_FLAGWRITE_X87C1Z));
		break;

	case XED_ICLASS_FYL2X:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST1), RegisterOrFlag::Flag(IL_FLAG_C1)},
			INTRINSIC_FYL2X, vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) },
			IL_FLAGWRITE_X87RND));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_FYL2XP1:
		il.AddInstruction(il.Intrinsic(vector<RegisterOrFlag> { RegisterOrFlag::Register(XED_REG_ST1), RegisterOrFlag::Flag(IL_FLAG_C1)},
			INTRINSIC_FYL2XP1, vector<ExprId> { il.Register(10, XED_REG_ST0), il.Register(10, XED_REG_ST1) },
			IL_FLAGWRITE_X87RND));
		il.AddInstruction(il.RegisterStackFreeReg(XED_REG_ST0));
		il.AddInstruction(il.SetRegister(2, REG_X87_TOP, il.Add(2, il.Register(2, REG_X87_TOP), il.Const(2, 1))));
		break;

	case XED_ICLASS_BSWAP:
		// BSWAP reverses the bytes of its single register operand in place. x86 leaves the flags
		// unaffected, matching the native operation.
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.ByteSwap(opOneLen, ReadILOperand(il, xedd, addr, 0, 0))));
		break;

	case XED_ICLASS_TZCNT:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.CountTrailingZeros(opOneLen, ReadILOperand(il, xedd, addr, 1, 1), IL_FLAGWRITE_LZTZCNT)));
		break;

	case XED_ICLASS_LZCNT:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.CountLeadingZeros(opOneLen, ReadILOperand(il, xedd, addr, 1, 1), IL_FLAGWRITE_LZTZCNT)));
		break;

	case XED_ICLASS_POPCNT:
		il.AddInstruction(WriteILOperand(il, xedd, addr, 0, 0,
			il.PopulationCount(opOneLen, ReadILOperand(il, xedd, addr, 1, 1), IL_FLAGWRITE_POPCNT)));
		break;

	default:
		LiftAsIntrinsic();
		break;
	}

	return true;
}
