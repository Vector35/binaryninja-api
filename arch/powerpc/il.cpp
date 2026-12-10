#include "lowlevelilinstruction.h"
#include "binaryninjaapi.h"

#include "disassembler.h"

#include "decode/decode.h"

using namespace BinaryNinja;

#include "il.h"
#include "util.h"

#define OTI_IMM_BIAS 1024
#define OTI_GPR0_ZERO 2048

#define MYLOG(...) while(0);
// #define MYLOG BinaryNinja::LogWarn

static uint32_t genMask(uint32_t mb, uint32_t me)
{
	uint32_t maskBegin = ~0u >> mb;
	uint32_t maskEnd = ~0u << (31 - me);

	return (mb <= me) ? (maskBegin & maskEnd) : (maskBegin | maskEnd);
}

static uint64_t genMask64(uint32_t mb, uint32_t me)
{
	uint64_t maskBegin = ~0ull >> mb;
	uint64_t maskEnd = ~0ull << (63 - me);

	return (mb <= me) ? (maskBegin & maskEnd) : (maskBegin | maskEnd);
}

#define PPC_IL_OPTIONS_DEFAULT	0
#define PPC_IL_EXTRA_DEFAULT	0

static ExprId operToIL(LowLevelILFunction &il, Operand* op,
	int options=PPC_IL_OPTIONS_DEFAULT, uint64_t extra=PPC_IL_EXTRA_DEFAULT, size_t regsz=4)
{
	ExprId res;

	if (!op)
	{
		MYLOG("ERROR: operToIL() got NULL operand\n");
		return il.Unimplemented();
	}

	switch (op->cls)
	{
		case PPC_OP_REG_RA:
		case PPC_OP_REG_RB:
		case PPC_OP_REG_RC:  // XXX: valid?
		case PPC_OP_REG_RD:
		case PPC_OP_REG_RS:
		case PPC_OP_REG_FRA:
		case PPC_OP_REG_FRB:
		case PPC_OP_REG_FRC:
		case PPC_OP_REG_FRD:
		case PPC_OP_REG_FRS:
			if (options & OTI_GPR0_ZERO && op->reg == PPC_REG_GPR0)
				res = il.Const(regsz, 0);
			else
				res = il.Register(regsz, op->reg);
			break;

		case PPC_OP_SIMM:
			if (options & OTI_IMM_BIAS)
			{
				/* the immediate should be biased with given value */
				res = il.Const(regsz, op->simm + extra);
			}
			else
			{
				/* the immediate is just a plain boring immediate */
				res = il.Const(regsz, op->simm);
			}
			break;

		case PPC_OP_UIMM:
			if (options & OTI_IMM_BIAS)
			{
				/* the immediate should be biased with given value */
				res = il.Const(regsz, op->uimm + extra);
			}
			else
			{
				/* the immediate is just a plain boring immediate */
				res = il.Const(regsz, op->uimm);
			}
			break;

		case PPC_OP_MEM_RA:
			if (options & OTI_GPR0_ZERO && op->mem.reg == PPC_REG_GPR0)
				res = il.Const(regsz, 0);
			else
				res = il.Register(regsz, op->mem.reg);

			if(options & OTI_IMM_BIAS)
				res = il.Add(regsz, res, il.Const(regsz, op->mem.offset + extra));
			else
				res = il.Add(regsz, res, il.Const(regsz, op->mem.offset));
			break;

		case PPC_OP_NONE:
		default:
			MYLOG("ERROR: don't know how to convert operand to IL\n");
			res = il.Unimplemented();
	}

	return res;
}

#define operToIL_a(il, op, regSz) operToIL(il, op, PPC_IL_OPTIONS_DEFAULT, PPC_IL_EXTRA_DEFAULT, regSz)

/* map PPC_REG_CRX to an IL flagwrite type (a named set of written flags */
int crxToFlagWriteType(Register reg, ppc_suf suf)
{
	if ((reg < PPC_REG_CRF0) || (reg > PPC_REG_CRF7))
		return IL_FLAGWRITE_NONE;

	/* when we have more flags... */
	int crx_index = reg - PPC_REG_CRF0;
	return (crx_index * PPC_SUF_SZ) + IL_FLAGWRITE_CR0_S + suf;
}

static ExprId ExtractConditionClause(LowLevelILFunction& il, uint8_t crBit, bool negate = false)
{
	// MYLOG("%s() crbit:%x", __func__, crBit);
	uint32_t flagBase = (crBit / 4) * 10;

	switch (crBit & 3)
	{
		case IL_FLAG_LT:
			if (negate) return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_GE);
			else        return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_LT);
		case IL_FLAG_GT:
			if (negate) return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_LE);
			else        return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_GT);
		case IL_FLAG_EQ:
			if (negate) return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_NE);
			else        return il.FlagGroup(flagBase + IL_FLAGGROUP_CR0_EQ);
	}

	ExprId result = il.Flag(crBit);

	if (negate)
		result = il.Not(0, result);

	return result;
}


static bool LiftConditionalBranch(LowLevelILFunction& il, uint8_t bo, uint8_t bi, BNLowLevelILLabel& takenLabel, BNLowLevelILLabel& falseLabel, size_t addressSize_a=4)
{
	bool testsCtr = !(bo & 4);
	bool testsCrBit = !(bo & 0x10);
	bool isConditional = testsCtr || testsCrBit;

	if (testsCtr)
	{
		ExprId cond, left, right;

		il.AddInstruction(
			il.SetRegister(addressSize_a, PPC_REG_CTR,
				il.Sub(addressSize_a,
					il.Register(addressSize_a, PPC_REG_CTR),
					il.Const(addressSize_a, 1))));

		left = il.Register(addressSize_a, PPC_REG_CTR);
		right = il.Const(addressSize_a, 0);

		if (bo & 2)
			cond = il.CompareEqual(addressSize_a, left, right);
		else
			cond = il.CompareNotEqual(addressSize_a, left, right);

		if (!testsCrBit)
		{
			il.AddInstruction(il.If(cond, takenLabel, falseLabel));
		}
		else
		{
			LowLevelILLabel trueLabel;
			il.AddInstruction(il.If(cond, trueLabel, falseLabel));
			il.MarkLabel(trueLabel);
		}
	}

	if (testsCrBit)
	{
		ExprId cond = ExtractConditionClause(il, bi, !(bo & 8));
		il.AddInstruction(il.If(cond, takenLabel, falseLabel));
	}

	return isConditional;
}

static bool LiftBranches(Architecture* arch, LowLevelILFunction &il, const Instruction *instruction, uint64_t addr,
	bool vleEnabled)
{
	size_t addressSize_l = arch->GetAddressSize();
	const uint64_t next = vleEnabled ? uint32_t(addr + instruction->numBytes) : addr + instruction->numBytes;
	switch (instruction->id)
	{
		case PPC_ID_Bx:
		{
			uint64_t target = instruction->operands[0].label;
			if (instruction->flags.lk && target == next)
			{
				il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_LR,
					il.ConstPointer(addressSize_l, target)));
				break;
			}

			BNLowLevelILLabel* label = il.GetLabelForAddress(arch, target);

			if (label && !(instruction->flags.lk && target != next))
			{
				/* branch to an instruction within the same function -- take
				 * 'lk' bit behavior into account, but don't emit as a call
				 */
				if (instruction->flags.lk)
				{
					il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_LR, il.ConstPointer(addressSize_l, next)));
				}	

				il.AddInstruction(il.Goto(*label));
			}
			else
			{
				ExprId dest = il.ConstPointer(addressSize_l, target);

				if (instruction->flags.lk)
					il.AddInstruction(il.Call(dest));
				else
					il.AddInstruction(il.Jump(dest));
			}

			break;
		}
		case PPC_ID_BCx: /* bc */
		case PPC_ID_VLE_E_BCx:
		case PPC_ID_VLE_SE_BC:
		{
			// LLIL decoding already normalizes VLE BO operands to PowerPC encodings.
			uint8_t bo = instruction->operands[0].uimm;
			uint8_t bi = instruction->operands[1].uimm;
			uint64_t target = instruction->operands[2].label;

			BNLowLevelILLabel *existingTakenLabel = il.GetLabelForAddress(arch, target);
			BNLowLevelILLabel *existingFalseLabel = il.GetLabelForAddress(arch, next);

			if (instruction->flags.lk)
			{
				il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_LR, il.ConstPointer(addressSize_l, next)));
			}

			LowLevelILLabel takenLabelManual, falseLabelManual;
			BNLowLevelILLabel* takenLabel = existingTakenLabel;
			BNLowLevelILLabel* falseLabel = existingFalseLabel;

			if (!takenLabel)
				takenLabel = &takenLabelManual;

			if (!falseLabel)
				falseLabel = &falseLabelManual;

			bool wasConditionalBranch = LiftConditionalBranch(il, bo, bi, *takenLabel, *falseLabel, addressSize_l);

			if (wasConditionalBranch && !existingTakenLabel)
			{
				il.MarkLabel(*takenLabel);
			}

			if (!wasConditionalBranch && existingTakenLabel)
			{
				il.AddInstruction(il.Goto(*takenLabel));
			}
			else if (target != next)
			{
				if (instruction->flags.lk)
				{
					il.AddInstruction(il.Call(il.ConstPointer(addressSize_l, target)));
					if (wasConditionalBranch)
					{
						il.AddInstruction(il.Goto(*falseLabel));
					}
				}
				else
					il.AddInstruction(il.Jump(il.ConstPointer(addressSize_l, target)));
			}

			if (wasConditionalBranch && !existingFalseLabel)
			{
				il.MarkLabel(*falseLabel);
			}

			break;
		}
		case PPC_ID_BCCTRx: /* bcctr, bclr */
		case PPC_ID_BCLRx:
		{
			uint8_t bo = instruction->operands[0].uimm;
			uint8_t bi = instruction->operands[1].uimm;
			bool blr = false;
			ExprId expr;
			switch (instruction->id)
			{
				case PPC_ID_BCCTRx:
					if (!(bo & 0x4))
						return false;
					expr = il.Register(addressSize_l, PPC_REG_CTR);
					blr = false;
					break;
				case PPC_ID_BCLRx:
					expr = il.Register(addressSize_l, PPC_REG_LR);
					blr = true;
					break;
				default:
					return false;
			}

			BNLowLevelILLabel *existingFalseLabel = il.GetLabelForAddress(arch, addr + instruction->numBytes);
			BNLowLevelILLabel* falseLabel = existingFalseLabel;

			LowLevelILLabel takenLabel, falseLabelManual;

			if (!falseLabel)
				falseLabel = &falseLabelManual;

			bool wasConditionalBranch = LiftConditionalBranch(il, bo, bi, takenLabel, *falseLabel, addressSize_l);

			if (wasConditionalBranch)
				il.MarkLabel(takenLabel);

			if (instruction->flags.lk)
			{
				if (blr && !wasConditionalBranch)
				{
					// BLRL branches through the old LR while setting LR to the next
					// instruction. Preserve that write if analysis turns the call into a return.
					il.AddInstruction(il.SetRegister(addressSize_l, LLIL_TEMP(0), expr));
					il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_LR,
						il.ConstPointer(addressSize_l, addr + instruction->numBytes)));
					expr = il.Register(addressSize_l, LLIL_TEMP(0));
				}
				il.AddInstruction(il.Call(expr));
				if (wasConditionalBranch)
					il.AddInstruction(il.Goto(*falseLabel));
			}
			else if (blr)
				il.AddInstruction(il.Return(expr));
			else
				il.AddInstruction(il.Jump(expr));

			if (wasConditionalBranch && !existingFalseLabel)
				il.MarkLabel(*falseLabel);

			break;
		}
		case PPC_ID_VLE_SE_BLRx:
		{
			if (instruction->flags.lk)
				il.AddInstruction(il.Call(il.Register(addressSize_l, PPC_REG_LR)));
			else
				il.AddInstruction(il.Return(il.Register(addressSize_l, PPC_REG_LR)));

			break;
		}
		case PPC_ID_VLE_SE_BCTRx:
		{
			if (instruction->flags.lk)
				il.AddInstruction(il.Call(il.Register(addressSize_l, PPC_REG_CTR)));
			else
				il.AddInstruction(il.Jump(il.Register(addressSize_l, PPC_REG_CTR)));

			break;
		}
		default:
			return false;
	}

	return true;
}


static ExprId ByteReverseRegister(LowLevelILFunction &il, uint32_t reg, size_t size)
{
	ExprId swap = BN_INVALID_EXPR;
	size_t opsz = (size > 4) ? 8 : 4;

	for (size_t srcIndex = 0; srcIndex < size; srcIndex++)
	{
		ExprId extracted = il.Register(opsz, reg);
		size_t dstIndex = size - srcIndex - 1;

		if (dstIndex > srcIndex)
		{
			ExprId mask = il.Const(opsz, 0xffull << (srcIndex * 8));
			extracted = il.And(opsz, extracted, mask);
			extracted = il.ShiftLeft(opsz, extracted, il.Const(opsz, (dstIndex - srcIndex) * 8));
		}
		else if (srcIndex > dstIndex)
		{
			ExprId mask = il.Const(opsz, 0xffull << (dstIndex * 8));
			extracted = il.LogicalShiftRight(opsz, extracted, il.Const(opsz, (srcIndex - dstIndex) * 8));
			extracted = il.And(opsz, extracted, mask);
		}

		if (swap == BN_INVALID_EXPR)
			swap = extracted;
		else
			swap = il.Or(opsz, swap, extracted);
	}

	return swap;
}


static void ByteReversedLoad(LowLevelILFunction &il, Instruction* instruction, size_t size, size_t address_size_a=4)
{
	ExprId addr = operToIL(il, &instruction->operands[1], OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, address_size_a);          // (rA|0)
	ExprId  val = il.Load(size, il.Add(address_size_a, addr, operToIL_a(il, &instruction->operands[2], address_size_a))); // [(rA|0) + (rB)]

	if (size < address_size_a)
	{
		val = il.ZeroExtend(address_size_a, val);
	}

	/* set reg immediately; this will cause xrefs to be sized correctly,
	 * we'll use this as the scratch while we calculate the swapped value */
	il.AddInstruction(il.SetRegister(address_size_a, instruction->operands[0].reg, val));               // rD = [(rA|0) + (rB)]
	ExprId swap = ByteReverseRegister(il, instruction->operands[0].reg, size);

	il.AddInstruction(il.SetRegister(address_size_a, instruction->operands[0].reg, swap));              // rD = swap([(rA|0) + (rB)])
}

static void ByteReversedStore(LowLevelILFunction &il, Instruction* instruction, size_t size, size_t addressSize_a=4)
{
	ExprId addr = operToIL(il, &instruction->operands[1], OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_a);   // (rA|0)
	addr = il.Add(addressSize_a, addr, operToIL_a(il, &instruction->operands[2], addressSize_a));          // (rA|0) + (rB)
	ExprId val = ByteReverseRegister(il, instruction->operands[0].reg, size); // rS = swap(rS)
	il.AddInstruction(il.Store(size, addr, val));                             // [(rA|0) + (rB)] = swap(rS)
}

// Power ISA SINGLE/DOUBLE memory conversions are bit packing, not arithmetic
// conversions: in particular they do not quiet signaling NaNs or update FPSCR.
static ExprId SingleBits(LowLevelILFunction& il, ExprId value)
{
	il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), value));
	auto source = [&]() { return il.Register(8, LLIL_TEMP(0)); };
	auto exponent = [&]() { return il.And(4, il.LowPart(4,
		il.LogicalShiftRight(8, source(), il.Const(1, 52))), il.Const(4, 0x7ff)); };
	auto sign = [&]() { return il.And(4, il.LowPart(4,
		il.LogicalShiftRight(8, source(), il.Const(1, 32))), il.Const(4, 0x80000000)); };
	LowLevelILLabel normal, smallLabel, denormal, zero, done;
	il.AddInstruction(il.If(il.CompareUnsignedGreaterThan(4, exponent(), il.Const(4, 896)), normal, smallLabel));
	il.MarkLabel(normal);
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(1), il.Or(4,
		il.And(4, il.LowPart(4, il.LogicalShiftRight(8, source(), il.Const(1, 32))), il.Const(4, 0xc0000000)),
		il.And(4, il.LowPart(4, il.LogicalShiftRight(8, source(), il.Const(1, 29))), il.Const(4, 0x3fffffff)))));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(smallLabel);
	il.AddInstruction(il.If(il.CompareUnsignedGreaterEqual(4, exponent(), il.Const(4, 874)), denormal, zero));
	il.MarkLabel(denormal);
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(1), il.Or(4, sign(), il.LowPart(4,
		il.LogicalShiftRight(8,
			il.Or(8, il.And(8, source(), il.Const(8, 0x000fffffffffffffULL)), il.Const(8, 1ULL << 52)),
			il.Sub(4, il.Const(4, 926), exponent()))))));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(zero);
	// Out-of-range nonzero inputs have undefined results; choose signed zero.
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(1), sign()));
	il.MarkLabel(done);
	return il.Register(4, LLIL_TEMP(1));
}

static ExprId DoubleBits(LowLevelILFunction& il, ExprId value)
{
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), value));
	auto source = [&]() { return il.Register(4, LLIL_TEMP(0)); };
	auto fraction = [&]() { return il.And(4, source(), il.Const(4, 0x7fffff)); };
	auto exponent = [&]() { return il.And(4,
		il.LogicalShiftRight(4, source(), il.Const(1, 23)), il.Const(4, 0xff)); };
	auto sign = [&]() { return il.ShiftLeft(8,
		il.ZeroExtend(8, il.And(4, source(), il.Const(4, 0x80000000))), il.Const(1, 32)); };
	LowLevelILLabel normal, smallLabel, denormal, zero, done;
	il.AddInstruction(il.If(il.CompareEqual(4, exponent(), il.Const(4, 0)), smallLabel, normal));
	il.MarkLabel(normal);
	ExprId exp = il.Add(8, il.ZeroExtend(8, exponent()), il.Const(8, 896));
	// Map exponent 255 to 2047 while preserving the NaN payload/signaling bit.
	exp = il.Add(8, exp, il.Mult(8, il.BoolToInt(8,
		il.CompareEqual(4, exponent(), il.Const(4, 255))), il.Const(8, 896)));
	il.AddInstruction(il.SetRegister(8, LLIL_TEMP(1), il.Or(8, sign(), il.Or(8,
		il.ShiftLeft(8, exp, il.Const(1, 52)),
		il.ShiftLeft(8, il.ZeroExtend(8, fraction()), il.Const(1, 29))))));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(smallLabel);
	il.AddInstruction(il.If(il.CompareEqual(4, fraction(), il.Const(4, 0)), zero, denormal));
	il.MarkLabel(denormal);
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(2),
		il.Sub(4, il.CountLeadingZeros(4, fraction()), il.Const(4, 8))));
	ExprId shift = il.Register(4, LLIL_TEMP(2));
	exp = il.Sub(8, il.Const(8, 897), il.ZeroExtend(8, shift));
	ExprId frac = il.And(4, il.ShiftLeft(4, fraction(), shift), il.Const(4, 0x7fffff));
	il.AddInstruction(il.SetRegister(8, LLIL_TEMP(1), il.Or(8, sign(), il.Or(8,
		il.ShiftLeft(8, exp, il.Const(1, 52)),
		il.ShiftLeft(8, il.ZeroExtend(8, frac), il.Const(1, 29))))));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(zero);
	il.AddInstruction(il.SetRegister(8, LLIL_TEMP(1), sign()));
	il.MarkLabel(done);
	return il.Register(8, LLIL_TEMP(1));
}

static void load_float(LowLevelILFunction& il,
	int load_sz,
	Operand* operand1, /* register that gets read/written */
	Operand* operand2, /* location the read/write occurs */
	Operand* operand3=0,
	bool update=false,
	size_t addrsz=4
	)
{
	ExprId tmp = BN_INVALID_EXPR;
	// assume single
	if (!load_sz)
		load_sz = 4;

	// operand1.reg = [operand2.reg + operand2.imm]
	if (operand2->cls == PPC_OP_MEM_RA)
	{
		if (operand2->mem.reg == PPC_REG_GPR0)
		{
			tmp = il.Const(addrsz, operand2->mem.offset);
		}
		else
		{
			tmp = il.Add(addrsz, il.Register(addrsz, operand2->mem.reg), il.Const(addrsz, operand2->mem.offset));
		}
	}
	else if (operand3 && operand3->cls == PPC_OP_REG_RB)
	{
		tmp = il.Add(addrsz, operToIL(il, operand2, OTI_GPR0_ZERO, 0, addrsz),
			operToIL_a(il, operand3, addrsz));
	}

	if (tmp == BN_INVALID_EXPR)
	{
		il.AddInstruction(il.Unimplemented());
		return;
	}
	// FPRs hold binary64 values, including single-precision loads.
	ExprId value = il.Operand(1, il.Load(load_sz, tmp));
	if (load_sz == 4)
		value = DoubleBits(il, value);
	il.AddInstruction(il.SetRegister(8, operand1->reg, value));

	if (update == true)
	{
		uint32_t base = operand2->cls == PPC_OP_MEM_RA ? operand2->mem.reg : operand2->reg;
		tmp = il.SetRegister(addrsz, base, tmp);
		il.AddInstruction(tmp);
	}
}

bool GetLowLevelILForPPCStringCopy(Architecture* arch, LowLevelILFunction& il, Instruction* load, Instruction* store)
{
	if (load->id != PPC_ID_LSWI || store->id != PPC_ID_STSWI
		|| load->numOperands != 3 || store->numOperands != 3
		|| load->operands[0].reg != store->operands[0].reg
		|| load->operands[2].uimm != store->operands[2].uimm)
		return false;

	const uint32_t firstReg = load->operands[0].reg;
	const uint32_t sourceReg = load->operands[1].reg;
	const uint32_t destReg = store->operands[1].reg;
	const uint32_t count = load->operands[2].uimm ? load->operands[2].uimm : 32;
	if (firstReg == PPC_REG_GPR0 && sourceReg == PPC_REG_GPR0)
		return false; // Invalid lswi form.

	vector<RegisterOrFlag> outputs;
	for (uint32_t offset = 0; offset < count; offset += 4)
	{
		const uint32_t reg = PPC_REG_GPR0 + ((firstReg - PPC_REG_GPR0 + offset / 4) % 32);
		// Reject invalid loads and stores whose destination address is changed by the load.
		if ((sourceReg != PPC_REG_GPR0 && reg == sourceReg) || (destReg != PPC_REG_GPR0 && reg == destReg))
			return false;
		outputs.push_back(RegisterOrFlag::Register(reg));
	}

	// Snapshot all source bytes before writing the destination, including when the
	// ranges overlap. Outputs retain the loaded words (zero-padded and zero-extended)
	// for later register uses, exactly as with the separate lswi and stswi.
	const size_t addressSize = arch->GetAddressSize();
	il.AddInstruction(il.Intrinsic(outputs, PPC_INTRIN_COPY_STRING_WORDS, {
		operToIL(il, &store->operands[1], OTI_GPR0_ZERO, 0, addressSize),
		operToIL(il, &load->operands[1], OTI_GPR0_ZERO, 0, addressSize), il.Const(4, count)}));
	return true;
}

static void LiftStringWord(Architecture* arch, LowLevelILFunction& il, Instruction* instruction)
{
	const size_t addressSize = arch->GetAddressSize();
	const bool littleEndian = arch->GetEndianness() == LittleEndian;
	const bool load = instruction->id == PPC_ID_LSWI;
	const uint32_t count = instruction->operands[2].uimm ? instruction->operands[2].uimm : 32;
	const uint32_t firstReg = instruction->operands[0].reg;
	const ExprId base = operToIL(il, &instruction->operands[1], OTI_GPR0_ZERO, 0, addressSize);
	auto address = [&](uint32_t offset) {
		return offset ? il.Add(addressSize, base, il.Const(addressSize, offset)) : base;
	};
	// String instructions place bytes left to right in the low word of each GPR.
	auto loadBytes = [&](size_t size, uint32_t offset) {
		ExprId value = il.Load(size, address(offset));
		return littleEndian && size > 1 ? il.ByteSwap(size, value) : value;
	};
	auto storeBytes = [&](size_t size, uint32_t offset, ExprId value) {
		if (littleEndian && size > 1)
			value = il.ByteSwap(size, value);
		il.AddInstruction(il.Store(size, address(offset), value));
	};

	for (uint32_t offset = 0; offset < count; offset += 4)
	{
		const uint32_t reg = PPC_REG_GPR0 + ((firstReg - PPC_REG_GPR0 + offset / 4) % 32);
		const uint32_t remaining = count - offset;
		const size_t size = remaining >= 4 ? 4 : remaining >= 2 ? 2 : 1;
		if (load)
		{
			ExprId value = loadBytes(size, offset);
			if (size < 4)
				value = il.ShiftLeft(4, il.ZeroExtend(4, value), il.Const(1, (4 - size) * 8));
			// A three-byte tail uses a halfword and a byte, without reading past the string.
			if (remaining == 3)
				value = il.Or(4, value, il.ShiftLeft(4, il.ZeroExtend(4, loadBytes(1, offset + 2)),
					il.Const(1, 8)));
			if (addressSize == 8)
				value = il.ZeroExtend(8, value);
			il.AddInstruction(il.SetRegister(addressSize, reg, value));
		}
		else
		{
			ExprId value = il.Register(4, reg);
			if (size < 4)
				value = il.LowPart(size, il.LogicalShiftRight(4, value, il.Const(1, (4 - size) * 8)));
			storeBytes(size, offset, value);
			if (remaining == 3)
				storeBytes(1, offset + 2,
					il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, reg), il.Const(1, 8))));
		}
	}
}

// DIVWE[U] and MODS/UW define only the low word on PPC64. A narrow write to
// a full-width GPR would zero-extend in core IL, which would invent a guarantee.
static void WriteWordResult(LowLevelILFunction& il, uint32_t reg, ExprId value, size_t addressSize)
{
	if (addressSize == 4)
	{
		il.AddInstruction(il.SetRegister(4, reg, value));
		return;
	}
	il.AddInstruction(il.SetRegister(8, LLIL_TEMP(1), il.Undefined()));
	il.AddInstruction(il.SetRegister(8, reg, il.Or(8, il.ZeroExtend(8, value),
		il.And(8, il.Register(8, LLIL_TEMP(1)), il.Const(8, 0xffffffff00000000ULL)))));
}

static void LiftWordModulo(LowLevelILFunction& il, Instruction* instruction, size_t addressSize, bool isSigned)
{
	auto* ops = instruction->operands;
	ExprId invalid = il.CompareEqual(4, il.Register(4, ops[2].reg), il.Const(4, 0));
	if (isSigned)
		invalid = il.Or(0, invalid, il.And(0,
			il.CompareEqual(4, il.Register(4, ops[1].reg), il.Const(4, 0x80000000)),
			il.CompareEqual(4, il.Register(4, ops[2].reg), il.Const(4, 0xffffffff))));
	LowLevelILLabel fail, success, done;
	il.AddInstruction(il.If(invalid, fail, success));
	il.MarkLabel(success);
	WriteWordResult(il, ops[0].reg, isSigned
		? il.ModSigned(4, il.Register(4, ops[1].reg), il.Register(4, ops[2].reg))
		: il.ModUnsigned(4, il.Register(4, ops[1].reg), il.Register(4, ops[2].reg)), addressSize);
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(fail);
	il.AddInstruction(il.SetRegister(addressSize, ops[0].reg, il.Undefined()));
	il.MarkLabel(done);
}

// Integer record forms compare the native-width result with zero and copy XER[SO].
static void RecordCR0(LowLevelILFunction& il, uint32_t reg, size_t size)
{
	il.AddInstruction(il.SetFlag(IL_FLAG_LT,
		il.CompareSignedLessThan(size, il.Register(size, reg), il.Const(size, 0))));
	il.AddInstruction(il.SetFlag(IL_FLAG_GT,
		il.CompareSignedGreaterThan(size, il.Register(size, reg), il.Const(size, 0))));
	il.AddInstruction(il.SetFlag(IL_FLAG_EQ,
		il.CompareEqual(size, il.Register(size, reg), il.Const(size, 0))));
	il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
}

static ExprId ReadCR(LowLevelILFunction& il)
{
	ExprId value = il.FlagBit(4, IL_FLAG_SO_7, 0);
	for (uint32_t flag = IL_FLAG_SO_7; flag > IL_FLAG_LT;)
	{
		--flag;
		value = il.Or(4, il.FlagBit(4, flag, 31 - flag), value);
	}
	return value;
}

static ExprId ReadXER(LowLevelILFunction& il)
{
	// Overlay the authoritative SO/OV/CA flags on the backing register.
	return il.Or(4, il.And(4, il.Register(4, PPC_REG_XER), il.Const(4, 0x1fffffff)), il.Or(4,
		il.FlagBit(4, IL_FLAG_XER_SO, 31), il.Or(4,
			il.FlagBit(4, IL_FLAG_XER_OV, 30), il.FlagBit(4, IL_FLAG_XER_CA, 29))));
}

static void WriteXERFlags(LowLevelILFunction& il, uint32_t reg)
{
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_SO, il.TestBit(4, il.Register(4, reg), il.Const(1, 31))));
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_OV, il.TestBit(4, il.Register(4, reg), il.Const(1, 30))));
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_CA, il.TestBit(4, il.Register(4, reg), il.Const(1, 29))));
}

static uint32_t BookESavedStateRegister(uint64_t spr)
{
	switch (spr)
	{
		case 26: return PPC_REG_SRR0;
		case 27: return PPC_REG_SRR1;
		case 58: return PPC_REG_CSRR0;
		case 59: return PPC_REG_CSRR1;
		case 570: return PPC_REG_MCSRR0;
		case 571: return PPC_REG_MCSRR1;
		case 574: return PPC_REG_DSRR0;
		case 575: return PPC_REG_DSRR1;
		default: return 0;
	}
}

// e200z4 Core Reference Manual, section 3.15: volatile context save and restore.
static void LiftVleContextTransfer(LowLevelILFunction& il, const Instruction* instruction)
{
	auto mem = instruction->operands[0];
	uint32_t base = mem.mem.reg;
	if (instruction->id == PPC_ID_VLE_E_LDVGPRW && base >= PPC_REG_GPR3 && base <= PPC_REG_GPR12)
	{
		// Restoring the address register must not change subsequent load addresses.
		il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), il.Register(4, base)));
		base = LLIL_TEMP(0);
	}
	uint32_t offset = mem.mem.offset;
	auto address = [&]() {
		auto result = il.Add(4, base == PPC_REG_GPR0 ? il.Const(4, 0) : il.Register(4, base), il.Const(4, offset));
		offset += 4;
		return result;
	};
	auto load = [&](uint32_t reg) { il.AddInstruction(il.SetRegister(4, reg, il.Load(4, address()))); };
	auto store = [&](ExprId value) { il.AddInstruction(il.Store(4, address(), value)); };
	auto storeReg = [&](uint32_t reg) { store(il.Register(4, reg)); };
	auto loadPair = [&](uint32_t first) { load(first); load(first + 1); };
	auto storePair = [&](uint32_t first) { storeReg(first); storeReg(first + 1); };
	switch (instruction->id)
	{
		case PPC_ID_VLE_E_LDVGPRW:
			load(PPC_REG_GPR0);
			for (uint32_t reg = PPC_REG_GPR3; reg <= PPC_REG_GPR12; ++reg)
				load(reg);
			break;
		case PPC_ID_VLE_E_STMVGPRW:
			storeReg(PPC_REG_GPR0);
			for (uint32_t reg = PPC_REG_GPR3; reg <= PPC_REG_GPR12; ++reg)
				storeReg(reg);
			break;
		case PPC_ID_VLE_E_LDVSPRW:
			load(LLIL_TEMP(0));
			for (uint32_t bit = 0; bit < 32; ++bit)
				il.AddInstruction(il.SetFlag(bit, il.TestBit(4, il.Register(4, LLIL_TEMP(0)), il.Const(1, 31 - bit))));
			load(PPC_REG_LR);
			load(PPC_REG_CTR);
			load(PPC_REG_XER);
			WriteXERFlags(il, PPC_REG_XER);
			break;
		case PPC_ID_VLE_E_STMVSPRW:
			store(ReadCR(il));
			storeReg(PPC_REG_LR);
			storeReg(PPC_REG_CTR);
			store(ReadXER(il));
			break;
		case PPC_ID_VLE_E_LDVSRRW: loadPair(PPC_REG_SRR0); break;
		case PPC_ID_VLE_E_STMVSRRW: storePair(PPC_REG_SRR0); break;
		case PPC_ID_VLE_E_LDVCSRRW: loadPair(PPC_REG_CSRR0); break;
		case PPC_ID_VLE_E_STMVCSRRW: storePair(PPC_REG_CSRR0); break;
		case PPC_ID_VLE_E_LDVDSRRW: loadPair(PPC_REG_DSRR0); break;
		case PPC_ID_VLE_E_STMVDSRRW: storePair(PPC_REG_DSRR0); break;
		case PPC_ID_VLE_E_LDVMCSRRW: loadPair(PPC_REG_MCSRR0); break;
		case PPC_ID_VLE_E_STMVMCSRRW: storePair(PPC_REG_MCSRR0); break;
		default: break;
	}
}

static void SetStoreConditionalCR0(LowLevelILFunction& il, bool succeeded)
{
	il.AddInstruction(il.SetFlag(IL_FLAG_LT, il.Const(0, 0)));
	il.AddInstruction(il.SetFlag(IL_FLAG_GT, il.Const(0, 0)));
	il.AddInstruction(il.SetFlag(IL_FLAG_EQ, il.Const(0, succeeded ? 1 : 0)));
	il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
}

static ExprId ReservationAddress(LowLevelILFunction& il, Operand* ra, Operand* rb, size_t addressSize)
{
	return il.Add(addressSize,
		operToIL(il, ra, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize),
		operToIL_a(il, rb, addressSize));
}

static void LiftLoadReserve(LowLevelILFunction& il, Instruction* instruction, size_t size, size_t addressSize)
{
	il.AddInstruction(il.SetRegister(addressSize, LLIL_TEMP(0),
		ReservationAddress(il, &instruction->operands[1], &instruction->operands[2], addressSize)));
	ExprId value = il.Load(size, il.Register(addressSize, LLIL_TEMP(0)));
	if (size < addressSize)
		value = il.ZeroExtend(addressSize, value);
	il.AddInstruction(il.SetRegister(addressSize, instruction->operands[0].reg, value));
	il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_SET_RESERVATION,
		{il.Register(addressSize, LLIL_TEMP(0)), il.Const(4, size)}));
}

static void LiftIndexedLoad(LowLevelILFunction& il, Instruction* instruction, size_t size,
	size_t addressSize, bool isSigned, bool update)
{
	const auto* ops = instruction->operands;
	if (update && (ops[1].cls != PPC_OP_REG_RA || ops[1].reg == PPC_REG_GPR0 || ops[1].reg == ops[0].reg))
	{
		il.AddInstruction(il.Undefined());
		return;
	}
	il.AddInstruction(il.SetRegister(addressSize, LLIL_TEMP(0),
		ReservationAddress(il, &instruction->operands[1], &instruction->operands[2], addressSize)));
	ExprId value = il.Load(size, il.Register(addressSize, LLIL_TEMP(0)));
	if (size < addressSize)
		value = isSigned ? il.SignExtend(addressSize, value) : il.ZeroExtend(addressSize, value);
	il.AddInstruction(il.SetRegister(addressSize, ops[0].reg, value));
	if (update)
		il.AddInstruction(il.SetRegister(addressSize, ops[1].reg, il.Register(addressSize, LLIL_TEMP(0))));
}

static void LiftStoreConditional(LowLevelILFunction& il, Instruction* instruction, size_t size, size_t addressSize)
{
	Operand* rs = &instruction->operands[0];
	Operand* ra = &instruction->operands[1];
	Operand* rb = &instruction->operands[2];

	il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(0))},
		PPC_INTRIN_CHECK_RESERVATION, {ReservationAddress(il, ra, rb, addressSize), il.Const(4, size)}));

	LowLevelILLabel success, fail, done;
	il.AddInstruction(il.If(
		il.Register(1, LLIL_TEMP(0)), success, fail));

	il.MarkLabel(success);
	ExprId value = (size < addressSize)
		? il.LowPart(size, operToIL_a(il, rs, addressSize))
		: operToIL_a(il, rs, size);
	il.AddInstruction(il.Store(size, ReservationAddress(il, ra, rb, addressSize), value));
	SetStoreConditionalCR0(il, true);
	il.AddInstruction(il.Goto(done));

	il.MarkLabel(fail);
	SetStoreConditionalCR0(il, false);

	il.MarkLabel(done);
}

static uint32_t TrapConditionMask(uint32_t id)
{
	switch (id)
	{
		case PPC_ID_TDLGT: case PPC_ID_TDLGTI:
		case PPC_ID_TWLGT: case PPC_ID_TWLGTI: return 0x01;
		case PPC_ID_TDLLT: case PPC_ID_TDLLTI:
		case PPC_ID_TWLLT: case PPC_ID_TWLLTI: return 0x02;
		case PPC_ID_TDEQ:  case PPC_ID_TDEQI:
		case PPC_ID_TWEQ:  case PPC_ID_TWEQI:  return 0x04;
		case PPC_ID_TDGT:  case PPC_ID_TDGTI:
		case PPC_ID_TWGT:  case PPC_ID_TWGTI:  return 0x08;
		case PPC_ID_TDLT:  case PPC_ID_TDLTI:
		case PPC_ID_TWLT:  case PPC_ID_TWLTI:  return 0x10;
		case PPC_ID_TDNE:  case PPC_ID_TDNEI:
		case PPC_ID_TWNE:  case PPC_ID_TWNEI:  return 0x18;
		case PPC_ID_TDU:   case PPC_ID_TDUI:
		case PPC_ID_TWU:   case PPC_ID_TWUI:
		case PPC_ID_TRAP:                      return 0x1f;
		case PPC_ID_TWGEI:                     return 0x0c;
		case PPC_ID_TWLEI:                     return 0x14;
		case PPC_ID_TWLLEI:                    return 0x06;
		default:                               return 0x00;
	}
}

static ExprId TrapCondition(LowLevelILFunction& il, uint32_t to, Operand* aOp, Operand* bOp, size_t size)
{
	ExprId a = operToIL_a(il, aOp, size);
	ExprId b = operToIL_a(il, bOp, size);

	switch (to & 0x1f)
	{
		case 0x01: return il.CompareUnsignedGreaterThan(size, a, b);
		case 0x02: return il.CompareUnsignedLessThan(size, a, b);
		case 0x03: return il.CompareNotEqual(size, a, b);
		case 0x04: return il.CompareEqual(size, a, b);
		case 0x05: return il.CompareUnsignedGreaterEqual(size, a, b);
		case 0x06: return il.CompareUnsignedLessEqual(size, a, b);
		case 0x08: return il.CompareSignedGreaterThan(size, a, b);
		case 0x0c: return il.CompareSignedGreaterEqual(size, a, b);
		case 0x10: return il.CompareSignedLessThan(size, a, b);
		case 0x14: return il.CompareSignedLessEqual(size, a, b);
		case 0x18: return il.CompareNotEqual(size, a, b);
		default: break;
	}

	static const uint32_t bits[5] = { 0x10, 0x08, 0x04, 0x02, 0x01 };
	ExprId cond = BN_INVALID_EXPR;
	bool first = true;
	for (int i = 0; i < 5; i++)
	{
		uint32_t bit = bits[i];
		if ((to & bit) == 0)
			continue;

		ExprId cmp;
		switch (bit)
		{
			case 0x10: cmp = il.CompareSignedLessThan(size, a, b); break;
			case 0x08: cmp = il.CompareSignedGreaterThan(size, a, b); break;
			case 0x04: cmp = il.CompareEqual(size, a, b); break;
			case 0x02: cmp = il.CompareUnsignedLessThan(size, a, b); break;
			default:   cmp = il.CompareUnsignedGreaterThan(size, a, b); break;
		}

		cond = first ? cmp : il.Or(0, cond, cmp);
		first = false;
	}

	return cond;
}

static void LiftTrap(LowLevelILFunction& il, Instruction* instruction, size_t size)
{
	uint32_t to;
	Operand* aOp;
	Operand* bOp;

	switch (instruction->id)
	{
		case PPC_ID_TD:
		case PPC_ID_TW:
		case PPC_ID_TDI:
		case PPC_ID_TWI:
			if (instruction->numOperands < 3)
			{
				il.AddInstruction(il.Unimplemented());
				return;
			}
			to = (uint32_t)instruction->operands[0].uimm;
			aOp = &instruction->operands[1];
			bOp = &instruction->operands[2];
			break;

		default:
			to = TrapConditionMask(instruction->id);
			aOp = &instruction->operands[0];
			bOp = &instruction->operands[1];
			break;
	}

	if ((to & 0x1f) == 0)
	{
		il.AddInstruction(il.Nop());
		return;
	}

	if ((to & 0x1f) == 0x1f)
	{
		il.AddInstruction(il.Trap(0));
		return;
	}

	LowLevelILLabel trapLabel, nextLabel;
	if (instruction->numOperands < 2)
	{
		il.AddInstruction(il.Unimplemented());
		return;
	}
	il.AddInstruction(il.If(TrapCondition(il, to, aOp, bOp, size), trapLabel, nextLabel));
	il.MarkLabel(trapLabel);
	il.AddInstruction(il.Trap(0));
	il.MarkLabel(nextLabel);
}

static void WriteXERBit(LowLevelILFunction& il, uint32_t bit, ExprId value)
{
	il.AddInstruction(il.SetRegister(4, PPC_REG_XER,
		il.Or(4, il.And(4, il.Register(4, PPC_REG_XER), il.Const(4, 0xffffffffULL ^ (1ULL << bit))),
			il.ShiftLeft(4, il.BoolToInt(4, value), il.Const(1, bit)))));
}

static void WriteOverflow(LowLevelILFunction& il, ExprId overflow, ExprId overflow32 = BN_INVALID_EXPR)
{
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_OV, overflow));
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_SO, il.Or(0, il.Flag(IL_FLAG_XER_SO), il.Flag(IL_FLAG_XER_OV))));
	// ISA 3.0 OE forms implemented here also report OV32. Other XER bits,
	// notably the string byte count and CA32, remain untouched.
	WriteXERBit(il, 19, overflow32 == BN_INVALID_EXPR ? il.Flag(IL_FLAG_XER_OV) : overflow32);
}

// Inputs are snapshots, so RT may alias either source and updating CA cannot
// change the carry-in used to compute OV, OV32, or CA32.
static ExprId AddSubResult(LowLevelILFunction& il, size_t size, bool subtract, bool isSigned)
{
	size_t wide = size * 2;
	ExprId a = il.Register(size, LLIL_TEMP(0));
	ExprId b = il.Register(size, LLIL_TEMP(1));
	ExprId carry = il.ZeroExtend(wide, il.Register(1, LLIL_TEMP(2)));
	if (isSigned)
	{
		a = il.SignExtend(wide, a);
		b = il.SignExtend(wide, b);
		ExprId value = subtract ? il.Sub(wide, b, a) : il.Add(wide, a, b);
		value = il.Add(wide, value, carry);
		return subtract ? il.Sub(wide, value, il.Const(wide, 1)) : value;
	}
	if (subtract)
		a = il.Not(size, a);
	return il.Add(wide, il.Add(wide, il.ZeroExtend(wide, a), il.ZeroExtend(wide, b)), carry);
}

static void LiftAddSub(LowLevelILFunction& il, Instruction* instruction, size_t size)
{
	auto* ops = instruction->operands;
	bool subtract = false, extended = false, carryOut = false, unary = false;
	ExprId b = BN_INVALID_EXPR;
	switch (instruction->id)
	{
	case PPC_ID_ADDEx: extended = carryOut = true; break;
	case PPC_ID_ADDCx: case PPC_ID_ADDICx: carryOut = true; break;
	case PPC_ID_ADDMEx:
	case PPC_ID_ADDZEx:
		extended = carryOut = unary = true;
		b = il.Const(size, instruction->id == PPC_ID_ADDMEx ? -1 : 0);
		break;
	case PPC_ID_SUBFEx: subtract = extended = carryOut = true; break;
	case PPC_ID_SUBFCx: case PPC_ID_SUBFICx: subtract = carryOut = true; break;
	case PPC_ID_SUBFx: subtract = true; break;
	case PPC_ID_SUBFMEx:
	case PPC_ID_SUBFZEx:
		subtract = extended = carryOut = unary = true;
		b = il.Const(size, instruction->id == PPC_ID_SUBFMEx ? -1 : 0);
		break;
	case PPC_ID_NEGx: subtract = unary = true; b = il.Const(size, 0); break;
	default: break;
	}
	if (instruction->numOperands < (unary ? 2u : 3u))
	{
		il.AddInstruction(il.Unimplemented());
		return;
	}
	if (!unary)
		b = operToIL_a(il, &ops[2], size);
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(0), operToIL_a(il, &ops[1], size)));
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(1), b));
	il.AddInstruction(il.SetRegister(1, LLIL_TEMP(2), extended
		? il.BoolToInt(1, il.Flag(IL_FLAG_XER_CA)) : il.Const(1, subtract ? 1 : 0)));
	// Keep architectural results at native width: the core's value/stack and
	// indirect-branch analysis does not evaluate 128-bit PPC64 expressions.
	// Widening is reserved for the independent status calculations below.
	ExprId a = il.Register(size, LLIL_TEMP(0));
	ExprId nativeB = il.Register(size, LLIL_TEMP(1));
	ExprId result;
	if (extended)
	{
		ExprId carry = il.CompareNotEqual(1, il.Register(1, LLIL_TEMP(2)), il.Const(1, 0));
		result = subtract ? il.SubBorrow(size, nativeB, a, il.Not(0, carry))
			: il.AddCarry(size, a, nativeB, carry);
	}
	else
		result = instruction->id == PPC_ID_NEGx ? il.Neg(size, a)
			: subtract ? il.Sub(size, nativeB, a) : il.Add(size, a, nativeB);
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(3), result));
	if (carryOut)
	{
		// CA feeds later ADC/SBB instructions, so it must also avoid 128-bit
		// value analysis. Use saved inputs/result and the incoming carry.
		ExprId nativeCarry;
		if (subtract)
			nativeCarry = extended ? il.CompareUnsignedGreaterThan(size, nativeB, a)
				: il.CompareUnsignedGreaterEqual(size, nativeB, a);
		else
			nativeCarry = il.CompareUnsignedLessThan(size, il.Register(size, LLIL_TEMP(3)), a);
		if (extended)
		{
			ExprId equal = il.CompareEqual(size, subtract ? nativeB : il.Register(size, LLIL_TEMP(3)), a);
			nativeCarry = il.Or(0, nativeCarry, il.And(0, equal,
				il.CompareNotEqual(1, il.Register(1, LLIL_TEMP(2)), il.Const(1, 0))));
		}
		il.AddInstruction(il.SetFlag(IL_FLAG_XER_CA, nativeCarry));
		WriteXERBit(il, 18, il.TestBit(8, AddSubResult(il, 4, subtract, false), il.Const(1, 32)));
	}
	if (instruction->flags.oe)
	{
		ExprId overflow = il.CompareNotEqual(size * 2, AddSubResult(il, size, subtract, true),
			il.SignExtend(size * 2, il.Register(size, LLIL_TEMP(3))));
		ExprId overflow32 = il.CompareNotEqual(8, AddSubResult(il, 4, subtract, true),
			il.SignExtend(8, il.Register(4, LLIL_TEMP(3))));
		WriteOverflow(il, overflow, overflow32);
	}
	il.AddInstruction(il.SetRegister(size, ops[0].reg, il.Register(size, LLIL_TEMP(3))));
	if (instruction->flags.rc)
		RecordCR0(il, ops[0].reg, size);
}

static void LiftArithmeticShift(LowLevelILFunction& il, Instruction* instruction, size_t addressSize)
{
	auto* ops = instruction->operands;
	bool word = instruction->id == PPC_ID_SRAWx || instruction->id == PPC_ID_SRAWIx;
	bool immediate = instruction->id == PPC_ID_SRAWIx || instruction->id == PPC_ID_SRADIx;
	size_t size = word ? 4 : 8;
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(0), il.Register(size, ops[1].reg)));
	il.AddInstruction(il.SetRegister(4, LLIL_TEMP(1), immediate ? il.Const(4, ops[2].uimm)
		: il.And(4, il.Register(4, ops[2].reg), il.Const(4, size * 16 - 1))));
	auto negative = [&]() { return il.CompareSignedLessThan(size, il.Register(size, LLIL_TEMP(0)), il.Const(size, 0)); };
	LowLevelILLabel large, normal, done;
	il.AddInstruction(il.If(il.CompareUnsignedGreaterEqual(4, il.Register(4, LLIL_TEMP(1)), il.Const(4, size * 8)), large, normal));
	il.MarkLabel(normal);
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(2),
		il.ArithShiftRight(size, il.Register(size, LLIL_TEMP(0)), il.Register(4, LLIL_TEMP(1)))));
	ExprId mask = il.Sub(size, il.ShiftLeft(size, il.Const(size, 1), il.Register(4, LLIL_TEMP(1))), il.Const(size, 1));
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_CA, il.And(0, negative(),
		il.CompareNotEqual(size, il.And(size, il.Register(size, LLIL_TEMP(0)), mask), il.Const(size, 0)))));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(large);
	il.AddInstruction(il.SetRegister(size, LLIL_TEMP(2),
		il.ArithShiftRight(size, il.Register(size, LLIL_TEMP(0)), il.Const(1, size * 8 - 1))));
	il.AddInstruction(il.SetFlag(IL_FLAG_XER_CA, negative()));
	il.MarkLabel(done);
	WriteXERBit(il, 18, il.Flag(IL_FLAG_XER_CA));
	ExprId result = il.Register(size, LLIL_TEMP(2));
	if (size < addressSize)
		result = il.SignExtend(addressSize, result);
	il.AddInstruction(il.SetRegister(addressSize, ops[0].reg, result));
	if (instruction->flags.rc)
		RecordCR0(il, ops[0].reg, addressSize);
}

static void InvalidateLegacyOverflow(LowLevelILFunction& il, Instruction* instruction)
{
	if (instruction->flags.oe)
		WriteOverflow(il, il.Unimplemented());
}

static void RecordCR1(LowLevelILFunction& il)
{
	for (uint32_t bit = 0; bit < 4; bit++)
		il.AddInstruction(il.SetFlag(IL_FLAG_LT_1 + bit,
			il.TestBit(4, il.Register(4, PPC_REG_FPSCR), il.Const(1, 31 - bit))));
}

static void LiftScalarFP(LowLevelILFunction& il, Instruction* instruction, uint32_t intrinsic)
{
	vector<ExprId> inputs;
	for (size_t i = 1; i < instruction->numOperands; i++)
		inputs.push_back(il.Register(8, instruction->operands[i].reg));
	inputs.push_back(il.Register(8, PPC_REG_FPSCR));
	il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(instruction->operands[0].reg),
		RegisterOrFlag::Register(PPC_REG_FPSCR)}, intrinsic, inputs));
	if (instruction->flags.rc)
		RecordCR1(il);
}

static void LiftFloatCompare(LowLevelILFunction& il, Instruction* instruction)
{
	uint32_t flagBase = 4 * (instruction->operands[0].reg - PPC_REG_CRF0);
	vector<RegisterOrFlag> outputs;
	for (uint32_t bit = 0; bit < 4; bit++)
		outputs.push_back(RegisterOrFlag::Flag(flagBase + bit));
	outputs.push_back(RegisterOrFlag::Register(PPC_REG_FPSCR));
	il.AddInstruction(il.Intrinsic(outputs,
		instruction->id == PPC_ID_FCMPU ? PPC_INTRIN_FCMPU : PPC_INTRIN_FCMPO,
		{il.Register(8, instruction->operands[1].reg), il.Register(8, instruction->operands[2].reg),
		 il.Register(8, PPC_REG_FPSCR)}));
}

// e200z759n3CRM Rev. 2, Ch. 5, pp. 154-186:
// Scalar EFS instructions have instruction-specific value/status and
// exception writeback semantics, including the sign-bit operations. As a
// result, these intrinsics avoid substituting ordinary IEEE operations or
// separately rounded MAC steps. Like native PPC FP, this models architectural
// values/state, not exception handler CFG edges.
static void LiftScalarEFS(LowLevelILFunction& il, Instruction* instruction, uint32_t intrinsic)
{
	vector<ExprId> inputs;
	for (size_t i = 1; i < instruction->numOperands; i++)
		inputs.push_back(il.Register(4, instruction->operands[i].reg));
    // Preserve the old destination for writeback suppression.
	inputs.push_back(il.Register(4, instruction->operands[0].reg));
	inputs.push_back(il.Register(4, PPC_REG_SPEFSCR));
	il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(instruction->operands[0].reg),
		RegisterOrFlag::Register(PPC_REG_SPEFSCR)}, intrinsic, inputs));
}

static void LiftEFSCompare(LowLevelILFunction& il, Instruction* instruction, uint32_t intrinsic)
{
	uint32_t flagBase = 4 * (instruction->operands[0].reg - PPC_REG_CRF0);
	vector<ExprId> inputs{il.Register(4, instruction->operands[1].reg),
		il.Register(4, instruction->operands[2].reg)};
	vector<RegisterOrFlag> outputs;
	// An enabled invalid exception can suppress the entire write to CR.
	// Normal completion defines only GT. The intrinsic also represents the
	// other three undefined bits without discarding old CR.
	for (uint32_t bit = 0; bit < 4; bit++)
	{
		inputs.push_back(il.Flag(flagBase + bit));
		outputs.push_back(RegisterOrFlag::Flag(flagBase + bit));
	}
	inputs.push_back(il.Register(4, PPC_REG_SPEFSCR));
	outputs.push_back(RegisterOrFlag::Register(PPC_REG_SPEFSCR));
	il.AddInstruction(il.Intrinsic(outputs, intrinsic, inputs));
}

static void LiftExtendedDivide(LowLevelILFunction& il, Instruction* instruction,
	size_t size, size_t addressSize, bool isSigned)
{
	const auto* ops = instruction->operands;
	const size_t wide = size * 2;
	ExprId invalid = il.CompareEqual(size, il.Register(size, ops[2].reg), il.Const(size, 0));
	if (isSigned)
		invalid = il.Or(0, invalid, il.And(0,
			il.CompareEqual(size, il.Register(size, ops[1].reg), il.Const(size, 1ULL << (size * 8 - 1))),
			il.CompareEqual(size, il.Register(size, ops[2].reg), il.Const(size, -1))));
	LowLevelILLabel fail, divide, success, done;
	il.AddInstruction(il.If(invalid, fail, divide));
	il.MarkLabel(divide);
	ExprId dividend = isSigned ? il.SignExtend(wide, il.Register(size, ops[1].reg))
		: il.ZeroExtend(wide, il.Register(size, ops[1].reg));
	dividend = il.ShiftLeft(wide, dividend, il.Const(1, size * 8));
	ExprId divisor = isSigned ? il.SignExtend(wide, il.Register(size, ops[2].reg))
		: il.ZeroExtend(wide, il.Register(size, ops[2].reg));
	il.AddInstruction(il.SetRegister(wide, LLIL_TEMP(0), isSigned
		? il.DivSigned(wide, dividend, divisor) : il.DivUnsigned(wide, dividend, divisor)));
	ExprId narrowed = il.LowPart(size, il.Register(wide, LLIL_TEMP(0)));
	ExprId extended = isSigned ? il.SignExtend(wide, narrowed) : il.ZeroExtend(wide, narrowed);
	il.AddInstruction(il.If(il.CompareEqual(wide, il.Register(wide, LLIL_TEMP(0)), extended), success, fail));
	il.MarkLabel(success);
	ExprId result = il.LowPart(size, il.Register(wide, LLIL_TEMP(0)));
	if (size < addressSize)
		WriteWordResult(il, ops[0].reg, result, addressSize);
	else
		il.AddInstruction(il.SetRegister(addressSize, ops[0].reg, result));
	if (instruction->flags.oe)
		WriteOverflow(il, il.Const(0, 0));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(fail);
	il.AddInstruction(il.SetRegister(addressSize, ops[0].reg, il.Undefined()));
	if (instruction->flags.oe)
		WriteOverflow(il, il.Const(0, 1));
	il.MarkLabel(done);
	if (instruction->flags.rc)
	{
		if (size < addressSize)
		{
			// Power ISA: the undefined upper word also makes CR0 LT/GT/EQ
			// undefined in 64-bit mode, even for a representable quotient.
			for (uint32_t flag = IL_FLAG_LT; flag <= IL_FLAG_EQ; flag++)
				il.AddInstruction(il.SetFlag(flag, il.Undefined()));
			il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
		}
		else
			RecordCR0(il, ops[0].reg, addressSize);
	}
}

static void LiftMultiply(LowLevelILFunction& il, Instruction* instruction, bool high, bool isSigned)
{
	const auto* ops = instruction->operands;
	ExprId product = isSigned
		? il.MultDoublePrecSigned(8, il.Register(8, ops[1].reg), il.Register(8, ops[2].reg))
		: il.MultDoublePrecUnsigned(8, il.Register(8, ops[1].reg), il.Register(8, ops[2].reg));
	il.AddInstruction(il.SetRegister(16, LLIL_TEMP(0), product));
	if (!high && instruction->flags.oe)
		WriteOverflow(il, il.CompareNotEqual(16, il.Register(16, LLIL_TEMP(0)),
			il.SignExtend(16, il.LowPart(8, il.Register(16, LLIL_TEMP(0))))));
	ExprId result = il.Register(16, LLIL_TEMP(0));
	if (high)
		result = il.LogicalShiftRight(16, result, il.Const(1, 64));
	il.AddInstruction(il.SetRegister(8, ops[0].reg, il.LowPart(8, result)));
	if (instruction->flags.rc)
		RecordCR0(il, ops[0].reg, 8);
}

// Guard invalid divisors before evaluating the divide. Exceptional results are
// architecturally undefined; OE still reports overflow and updates sticky SO.
static void LiftDivide(LowLevelILFunction& il, Instruction* instruction, size_t size, bool isSigned)
{
	const auto* ops = instruction->operands;
	ExprId invalid = il.CompareEqual(size, il.Register(size, ops[2].reg), il.Const(size, 0));
	if (isSigned)
		invalid = il.Or(0, invalid, il.And(0,
			il.CompareEqual(size, il.Register(size, ops[1].reg), il.Const(size, 1ULL << (size * 8 - 1))),
			il.CompareEqual(size, il.Register(size, ops[2].reg), il.Const(size, -1))));
	LowLevelILLabel fail, success, done;
	il.AddInstruction(il.If(invalid, fail, success));
	il.MarkLabel(success);
	il.AddInstruction(il.SetRegister(size, ops[0].reg, isSigned
		? il.DivSigned(size, il.Register(size, ops[1].reg), il.Register(size, ops[2].reg))
		: il.DivUnsigned(size, il.Register(size, ops[1].reg), il.Register(size, ops[2].reg))));
	if (instruction->flags.oe)
		WriteOverflow(il, il.Const(0, 0));
	il.AddInstruction(il.Goto(done));
	il.MarkLabel(fail);
	il.AddInstruction(il.SetRegister(size, ops[0].reg, il.Undefined()));
	if (instruction->flags.oe)
		WriteOverflow(il, il.Const(0, 1));
	il.MarkLabel(done);
	if (instruction->flags.rc)
		RecordCR0(il, ops[0].reg, size);
}

/* returns TRUE - if this IL continues
          FALSE - if this IL terminates a block */
bool GetLowLevelILForPPCInstruction(Architecture *arch, LowLevelILFunction &il,
	Instruction* instruction, uint64_t addr, uint32_t decodeFlags)
{
	const bool speEnabled = (decodeFlags & DECODE_FLAGS_SPE) != 0;
	if (LiftBranches(arch, il, instruction, addr, (decodeFlags & DECODE_FLAGS_VLE) != 0))
		return true;

	int i;
	size_t addressSize_l = arch->GetAddressSize();
	size_t opSize = 4;

	bool rc = true;

	/* create convenient access to instruction operands */
	Operand *oper0=NULL, *oper1=NULL, *oper2=NULL, *oper3=NULL, *oper4=NULL;
	#define REQUIRE1OP if(!oper0) goto ReturnUnimpl;
	#define REQUIRE2OPS if(!oper0 || !oper1) goto ReturnUnimpl;
	#define REQUIRE3OPS if(!oper0 || !oper1 || !oper2) goto ReturnUnimpl;
	#define REQUIRE4OPS if(!oper0 || !oper1 || !oper2 || !oper3) goto ReturnUnimpl;
	#define REQUIRE5OPS if(!oper0 || !oper1 || !oper2 || !oper3 || !oper4) goto ReturnUnimpl;

	switch (instruction->numOperands)
	{
		default:
		case 5: oper4 = &(instruction->operands[4]); FALL_THROUGH
		case 4: oper3 = &(instruction->operands[3]); FALL_THROUGH
		case 3: oper2 = &(instruction->operands[2]); FALL_THROUGH
		case 2: oper1 = &(instruction->operands[1]); FALL_THROUGH
		case 1: oper0 = &(instruction->operands[0]); FALL_THROUGH
		case 0: while(0);
	}

	ExprId ei0 = BN_INVALID_EXPR, ei1 = BN_INVALID_EXPR, ei2 = BN_INVALID_EXPR;

	switch (instruction->id)
	{
		/* add
			"add." also updates the CR0 bits */
		case PPC_ID_ADDx: /* add */
		case PPC_ID_ADDEx: /* add, extended (+ carry flag) */
		case PPC_ID_ADDMEx: /* add, extended (+ carry flag) minus one */
		case PPC_ID_ADDZEx:
		case PPC_ID_ADDCx: /* add, carrying */
		case PPC_ID_ADDICx: /* add immediate, carrying */
			LiftAddSub(il, instruction, addressSize_l);
			break;

		case PPC_ID_ADDIx: /* add immediate, eg: addi rD, rA, <imm> */
		case PPC_ID_ADDIS: /* add immediate, shifted */
			REQUIRE3OPS
			if (instruction->id == PPC_ID_ADDIS)
				ei0 = il.Const(addressSize_l, static_cast<uint64_t>(oper2->simm) << 16);
			else
				ei0 = il.Const(addressSize_l, oper2->simm);
			ei0 = il.Add(
				addressSize_l,
				operToIL_a(il, oper1, addressSize_l),
				ei0
			);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0);
			il.AddInstruction(ei0);
			if (instruction->flags.rc)
				RecordCR0(il, oper0->reg, addressSize_l);
			break;

		case PPC_ID_LIS: /* load immediate, shifted */
			REQUIRE2OPS
			ei0 = il.SetRegister(
				addressSize_l,
				oper0->reg,
				il.ConstPointer(addressSize_l, oper1->simm << 16)
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_LI: /* load immediate */
			REQUIRE2OPS
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, operToIL_a(il, oper1, addressSize_l)));
			break;

		case PPC_ID_ANDx:
		case PPC_ID_ANDCx: // and [with complement]
		case PPC_ID_NANDx:
			REQUIRE3OPS
			ei0 = operToIL_a(il, oper2, addressSize_l);
			if (instruction->id == PPC_ID_ANDCx)
				ei0 = il.Not(addressSize_l, ei0);
			ei0 = il.And(addressSize_l, operToIL_a(il, oper1, addressSize_l), ei0);
			if (instruction->id == PPC_ID_NANDx)
				ei0 = il.Not(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_ANDIx:
		case PPC_ID_ANDIS:
			REQUIRE3OPS
			if (instruction->id == PPC_ID_ANDIS)
				ei0 = il.Const(addressSize_l, oper2->uimm << 16);
			else
				ei0 = il.Const(addressSize_l, oper2->uimm);
			ei0 = il.And(addressSize_l, operToIL_a(il, oper1, addressSize_l), ei0);

			// VLE instructions that get translated to ANDIx may
			// not have the rc bit set
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_CMPW: /* compare (signed) word(32-bit) */
			REQUIRE3OPS
			ei0 = operToIL(il, oper1);
			ei1 = operToIL(il, oper2);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_S));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPLW: /* compare logical(unsigned) word(32-bit) */
			REQUIRE3OPS
			ei0 = operToIL(il, oper1);
			ei1 = operToIL(il, oper2);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_U));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPEQB:
		{
			REQUIRE3OPS
			uint32_t crf = oper0->reg - PPC_REG_CRF0;

			ei0 = BN_INVALID_EXPR;
			for (uint32_t byteIdx = 0; byteIdx < 8; byteIdx++)
			{
				ei1 = il.CompareEqual(1,
					il.LowPart(1, il.LogicalShiftRight(8, il.Register(8, oper2->reg), il.Const(1, 8*byteIdx))),
					il.LowPart(1, il.Register(8, oper1->reg)));
				ei0 = (byteIdx == 0) ? ei1 : il.Or(0, ei0, ei1);
			}

			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_LT, il.Const(0, 0)));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_GT, ei0));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_EQ, il.Const(0, 0)));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_SO, il.Const(0, 0)));
			break;
		}

		case PPC_ID_CMPRB:
		{
			REQUIRE4OPS
			uint32_t crf = oper0->reg - PPC_REG_CRF0;

			ei0 = il.And(0,
				il.CompareUnsignedGreaterEqual(1,
					il.LowPart(1, il.Register(4, oper2->reg)),
					il.LowPart(1, il.Register(4, oper3->reg))),
				il.CompareUnsignedLessEqual(1,
					il.LowPart(1, il.Register(4, oper2->reg)),
					il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, oper3->reg), il.Const(1, 8)))));

			if (oper1->uimm == 1)
			{
				ei1 = il.And(0,
					il.CompareUnsignedGreaterEqual(1,
						il.LowPart(1, il.Register(4, oper2->reg)),
						il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, oper3->reg), il.Const(1, 16)))),
					il.CompareUnsignedLessEqual(1,
						il.LowPart(1, il.Register(4, oper2->reg)),
						il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, oper3->reg), il.Const(1, 24)))));
				ei0 = il.Or(0, ei0, ei1);
			}

			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_LT, il.Const(0, 0)));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_GT, ei0));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_EQ, il.Const(0, 0)));
			il.AddInstruction(il.SetFlag(4*crf + IL_FLAG_SO, il.Const(0, 0)));
			break;
		}

		case PPC_ID_CMPWI: /* compare (signed) word(32-bit) immediate */
			REQUIRE3OPS
			ei0 = operToIL(il, oper1);
			ei1 = operToIL_a(il, oper2, addressSize_l);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_S));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPLWI: /* compare logical(unsigned) word(32-bit) immediate */
			REQUIRE3OPS
			ei0 = operToIL(il, oper1);
			ei1 = operToIL_a(il, oper2, addressSize_l);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_U));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPD: /* compare (signed) d-word(64-bit) */
			REQUIRE2OPS
			ei0 = operToIL_a(il, oper1, 8);
			ei1 = operToIL_a(il, oper2, 8);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_S));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPLD: /* compare logical(unsigned) d-word(64-bit) */
			REQUIRE2OPS
			ei0 = operToIL_a(il, oper1, 8);
			ei1 = operToIL_a(il, oper2, 8);
			ei2 = il.Sub(addressSize_l, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_U));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPDI:
			REQUIRE2OPS
			ei0 = operToIL_a(il, oper1, 8);
			ei1 = operToIL_a(il, oper2, 8);
			ei2 = il.Sub(8, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_S));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CMPLDI:
			REQUIRE2OPS
			ei0 = operToIL_a(il, oper1, 8);
			ei1 = operToIL_a(il, oper2, 8);
			ei2 = il.Sub(8, ei0, ei1, crxToFlagWriteType(oper0->reg, PPC_SUF_U));
			il.AddInstruction(ei2);
			break;

		case PPC_ID_CRAND:
		case PPC_ID_CRANDC:
		case PPC_ID_CRNAND:
			REQUIRE3OPS
			ei0 = il.Flag(oper1->crbit);
			ei1 = il.Flag(oper2->crbit);
			if (instruction->id == PPC_ID_CRANDC)
				ei1 = il.Not(0, ei1);
			ei0 = il.And(0, ei0, ei1);
			if (instruction->id == PPC_ID_CRNAND)
				ei0 = il.Not(0, ei0);
			il.AddInstruction(il.SetFlag(oper0->crbit, ei0));
			break;

		case PPC_ID_CROR:
		case PPC_ID_CRORC:
		case PPC_ID_CRNOR:
			REQUIRE3OPS
			ei0 = il.Flag(oper1->crbit);
			ei1 = il.Flag(oper2->crbit);
			if (instruction->id == PPC_ID_CRORC)
				ei1 = il.Not(0, ei1);
			ei0 = il.Or(0, ei0, ei1);
			if (instruction->id == PPC_ID_CRNOR)
				ei0 = il.Not(0, ei0);
			il.AddInstruction(il.SetFlag(oper0->crbit, ei0));
			break;

		case PPC_ID_CREQV:
		case PPC_ID_CRXOR:
			REQUIRE3OPS
			ei0 = il.Flag(oper1->crbit);
			ei1 = il.Flag(oper2->crbit);
			ei0 = il.Xor(0, ei0, ei1);
			if (instruction->id == PPC_ID_CREQV)
				ei0 = il.Not(0, ei0);
			il.AddInstruction(il.SetFlag(oper0->crbit, ei0));
			break;

		case PPC_ID_CRSET:
			REQUIRE1OP
			ei0 = il.SetFlag(oper0->crbit, il.Const(0, 1));
			il.AddInstruction(ei0);
			break;

		case PPC_ID_CRCLR:
			REQUIRE1OP
			ei0 = il.SetFlag(oper0->crbit, il.Const(0, 0));
			il.AddInstruction(ei0);
			break;

		case PPC_ID_CRNOT:
		case PPC_ID_CRMOVE:
			REQUIRE2OPS
			ei0 = il.Flag(oper1->crbit);
			if (instruction->id == PPC_ID_CRNOT)
				ei0 = il.Not(0, ei0);
			ei0 = il.SetFlag(oper0->crbit, ei0);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_MFCR:
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(4, oper0->reg, ReadCR(il)));
			break;

        case PPC_ID_MFSPR:
           REQUIRE2OPS
           if (uint32_t reg = (decodeFlags & DECODE_FLAGS_VLE) ? BookESavedStateRegister(oper1->uimm) : 0)
               il.AddInstruction(il.SetRegister(4, oper0->reg, il.Register(4, reg)));
           else if (speEnabled && oper1->uimm == 512)
               il.AddInstruction(il.SetRegister(4, oper0->reg, il.Register(4, PPC_REG_SPEFSCR)));
           else if (oper1->uimm == 268 || oper1->uimm == 269)
               il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
                   oper1->uimm == 268 ? PPC_INTRIN_MFTB : PPC_INTRIN_MFTBU, {}));
           else
               il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
                   PPC_INTRIN_MFSPR, {il.Const(4, oper1->uimm)}));
           break;

        case PPC_ID_MTSPR:
           REQUIRE2OPS
           if (uint32_t reg = (decodeFlags & DECODE_FLAGS_VLE) ? BookESavedStateRegister(oper0->uimm) : 0)
               il.AddInstruction(il.SetRegister(4, reg, il.Register(4, oper1->reg)));
           else if (speEnabled && oper0->uimm == 512)
               // e200z759n3CRM Rev. 2, 5.2.1: MODE readback depends on the implementation.
               il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(PPC_REG_SPEFSCR)},
                   PPC_INTRIN_MTSPEFSCR, {il.Register(4, PPC_REG_SPEFSCR), il.Register(4, oper1->reg)}));
           else
               il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_MTSPR,
                   {il.Const(4, oper0->uimm), operToIL_a(il, oper1, addressSize_l)}));
           break;

        case PPC_ID_MFMSR:
           REQUIRE1OP
           il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, il.Register(addressSize_l, PPC_REG_MSR)));
           break;

        case PPC_ID_MTMSR:
        case PPC_ID_MTMSRD:
           REQUIRE1OP
           il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(PPC_REG_MSR)},
               instruction->id == PPC_ID_MTMSR ? PPC_INTRIN_MTMSR : PPC_INTRIN_MTMSRD,
               {il.Register(addressSize_l, PPC_REG_MSR), operToIL_a(il, oper0, addressSize_l),
                il.Const(4, instruction->numOperands > 1 ? oper1->uimm : 0)}));
           break;

		case PPC_ID_WRTEE:
		case PPC_ID_WRTEEI:
		{
			REQUIRE1OP
			// Book E changes only MSR[EE] (LSB-numbered bit 15).
			ExprId ee = instruction->id == PPC_ID_WRTEEI
				? il.Const(addressSize_l, (oper0->uimm & 1) << 15)
				: il.And(addressSize_l, operToIL_a(il, oper0, addressSize_l), il.Const(addressSize_l, 1u << 15));
			il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_MSR,
				il.Or(addressSize_l,
					il.And(addressSize_l, il.Register(addressSize_l, PPC_REG_MSR), il.Const(addressSize_l, ~(1ULL << 15))), ee)));
			break;
		}

		case PPC_ID_MCRF:
		{
			REQUIRE2OPS
			uint32_t from = oper1->reg - PPC_REG_CRF0;
			uint32_t to = oper0->reg - PPC_REG_CRF0;

			for (uint32_t bit = 0; bit < 4; ++bit)
				il.AddInstruction(il.SetFlag(4 * to + bit, il.Flag(4 * from + bit)));

			break;

		}

		case PPC_ID_MTCRF:
			REQUIRE2OPS
			for (uint8_t test = 0x80, i = 0; test; test >>= 1, i++)
			{
				if (test & oper0->uimm)
				{
					ei0 = il.Or(4, il.Register(4, oper1->reg), il.Const(4, 0), IL_FLAGWRITE_MTCR0 + i);
					il.AddInstruction(ei0);
				}
			}
			break;

		case PPC_ID_MTOCRF:
			REQUIRE2OPS
			for (uint8_t test = 0x80, i = 0; test; test >>= 1, i++)
			{
				if (test & oper0->uimm)
				{
					for (uint32_t bit = 0; bit < 4; bit++)
						il.AddInstruction(il.SetFlag(4 * i + bit,
							il.TestBit(4, il.Register(4, oper1->reg), il.Const(1, 31 - 4 * i - bit))));
				}
			}
			break;

		case PPC_ID_MFOCRF:
		{
			REQUIRE2OPS
			ei0 = BN_INVALID_EXPR;
			for (uint32_t n = 0; n < 8; n++)
			{
				if ((oper1->uimm & (0x80u >> n)) == 0)
					continue;

				ei1 = il.Or(4,
					il.FlagBit(4, 4*n + IL_FLAG_LT, 31 - 4*n),
					il.Or(4,
						il.FlagBit(4, 4*n + IL_FLAG_GT, 30 - 4*n),
						il.Or(4,
							il.FlagBit(4, 4*n + IL_FLAG_EQ, 29 - 4*n),
							il.FlagBit(4, 4*n + IL_FLAG_SO, 28 - 4*n))));
				ei0 = (ei0 == BN_INVALID_EXPR) ? ei1 : il.Or(4, ei0, ei1);
			}

			if (ei0 == BN_INVALID_EXPR)
				ei0 = il.Const(4, 0);

			if (addressSize_l == 8)
				ei0 = il.ZeroExtend(8, ei0);
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, ei0));
			break;
		}

		case PPC_ID_EXTSBx:
		case PPC_ID_EXTSHx:
			REQUIRE2OPS
			ei0 = il.Register(addressSize_l, oper1->reg);
			if (instruction->id == PPC_ID_EXTSBx)
			{
				ei0 = il.LowPart(1, ei0);
			}
			else
			{
				ei0 = il.LowPart(2, ei0);
			}
			ei0 = il.SignExtend(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_EXTSWx:
			REQUIRE2OPS
			ei0 = il.Register(8, oper1->reg);
			ei0 = il.LowPart(4, ei0);
			ei0 = il.SignExtend(8, ei0);
			ei0 = il.SetRegister(8, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_ISEL:
			REQUIRE4OPS
			{
				LowLevelILLabel trueLabel, falseLabel, doneLabel;
				uint32_t crBit = oper3->crbit;
				uint32_t cr = crBit / 4;

				switch (crBit % 4)
				{
				case 3:
					// summary overflow - no nice conditions right now
					ei0 = il.Flag(IL_FLAG_LT + crBit);
					break;
				default:
					// turn it into the simplest flag groups/conditionals
					// the flag groups representing set bits are always even,
					// and each cr's flag group starts at a multiple of 10
					ei0 = il.FlagGroup(IL_FLAGGROUP_CR0_LT + (cr * 10) + ((crBit % 4) * 2));
					break;
				}

				ei1 = il.Register(4, oper1->reg);
				ei2 = il.Register(4, oper2->reg);
				il.AddInstruction(il.If(ei0, trueLabel, falseLabel));

				/* true case */
				il.MarkLabel(trueLabel);
				ei0 = il.SetRegister(4, oper0->reg, ei1);
				il.AddInstruction(ei0);
				il.AddInstruction(il.Goto(doneLabel));

				/* false case */
				il.MarkLabel(falseLabel);
				ei0 = il.SetRegister(4, oper0->reg, ei2);
				il.AddInstruction(ei0);
				il.AddInstruction(il.Goto(doneLabel));

				/* done */
				il.MarkLabel(doneLabel);
			}
			break;

		case PPC_ID_LSWI:
			REQUIRE3OPS
			LiftStringWord(arch, il, instruction);
			break;

		case PPC_ID_LMW:
			REQUIRE2OPS
			for (i = oper0->reg; i <= PPC_REG_GPR31; ++i)
			{
				ei0 = il.SetRegister(4,
					i,             // dest
					il.Load(4,     // source
						operToIL(il, oper1, OTI_IMM_BIAS, (i-(oper0->reg))*4, addressSize_l)
					)
				);

				il.AddInstruction(ei0);
			}

			break;

		/*
			load byte and zero extend [and update]
		*/
		case PPC_ID_LBZ:
		case PPC_ID_LBZU:
		case PPC_ID_VLE_SE_LBZ:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_LBZ)
				options = 0;

			REQUIRE2OPS
			ei0 = operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l); // d(rA) or 0
			ei0 = il.Load(1, ei0);                    // [d(rA)]
			ei0 = il.ZeroExtend(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0); // rD = [d(rA)]
			il.AddInstruction(ei0);

			// if update, rA is set to effective address (d(rA))
			if(instruction->id == PPC_ID_LBZU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/*
			load half word [and zero/sign extend] [and update]
		*/
		case PPC_ID_LBZX:
		case PPC_ID_LBZUX:
			REQUIRE3OPS
			LiftIndexedLoad(il, instruction, 1, addressSize_l, false, instruction->id == PPC_ID_LBZUX);
			break;
		case PPC_ID_LBARX:
			REQUIRE3OPS
			LiftLoadReserve(il, instruction, 1, addressSize_l);
			break;
		case PPC_ID_LHARX:
			REQUIRE3OPS
			LiftLoadReserve(il, instruction, 2, addressSize_l);
			break;

		/*
			load half word [and zero/sign extend] [and update]
		*/
		case PPC_ID_LHZ:
		case PPC_ID_LHZU:
		case PPC_ID_LHA:
		case PPC_ID_LHAU:
		case PPC_ID_VLE_SE_LHZ:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_LHZ)
				options = 0;

			REQUIRE2OPS
			ei0 = operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l); // d(rA) or 0
			ei0 = il.Load(2, ei0);                    // [d(rA)]
			if(instruction->id == PPC_ID_LHZ || instruction->id == PPC_ID_LHZU)
				ei0 = il.ZeroExtend(addressSize_l, ei0);
			else
				ei0 = il.SignExtend(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0); // rD = [d(rA)]
			il.AddInstruction(ei0);

			// if update, rA is set to effective address (d(rA))
			if (instruction->id == PPC_ID_LHZU || instruction->id == PPC_ID_LHAU)
			{
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/*
			load half word [and zero/sign extend] [and update]
		*/
		case PPC_ID_LHZX:
		case PPC_ID_LHZUX:
		case PPC_ID_LHAX:
		case PPC_ID_LHAUX:
			REQUIRE3OPS
			LiftIndexedLoad(il, instruction, 2, addressSize_l,
				instruction->id == PPC_ID_LHAX || instruction->id == PPC_ID_LHAUX,
				instruction->id == PPC_ID_LHZUX || instruction->id == PPC_ID_LHAUX);
			break;

		/*
			load word [and zero] [and update]
		*/
		case PPC_ID_LWZ:
		case PPC_ID_LWZU:
		case PPC_ID_VLE_SE_LWZ:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_LWZ)
				options = 0;

			REQUIRE2OPS
			ei0 = operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l); // d(rA) or 0
			ei0 = il.Load(4, ei0);                    // [d(rA)]
			if(addressSize_l == 8)
			{
				ei0 = il.ZeroExtend(addressSize_l, ei0);
			}
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0); // rD = [d(rA)]
			il.AddInstruction(ei0);

			// if update, rA is set to effective address (d(rA))
			if(instruction->id == PPC_ID_LWZU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/*
			load word [and zero] [and update]
		*/
		case PPC_ID_LWZX:
		case PPC_ID_LWZUX:
			REQUIRE3OPS
			LiftIndexedLoad(il, instruction, 4, addressSize_l, false, instruction->id == PPC_ID_LWZUX);
			break;

		case PPC_ID_LWARX:
			REQUIRE3OPS
			LiftLoadReserve(il, instruction, 4, addressSize_l);
			break;
		case PPC_ID_LDARX:
			REQUIRE3OPS
			LiftLoadReserve(il, instruction, 8, addressSize_l);
			break;

		/*
			load doubleword [and update]
		*/
		case PPC_ID_LD:
		case PPC_ID_LDU:
			REQUIRE2OPS
			ei0 = operToIL(il, oper1, OTI_GPR0_ZERO, 0, addressSize_l);
			ei0 = il.Load(8, ei0);                    // [d(rA)]
			ei0 = il.SetRegister(8, oper0->reg, ei0); // rD = [d(rA)]
			il.AddInstruction(ei0);

			// if update, rA is set to effective address (d(rA))
			if(instruction->id == PPC_ID_LDU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;

		/*
			load doubleword [and update]
		*/
		case PPC_ID_LDX:
		case PPC_ID_LDUX:
			REQUIRE3OPS
			LiftIndexedLoad(il, instruction, 8, addressSize_l, false, instruction->id == PPC_ID_LDUX);
			break;

		case PPC_ID_LWA:
			REQUIRE2OPS
			ei0 = operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l);
			ei0 = il.Load(4, ei0);
			ei0 = il.SignExtend(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_LWAX:
		case PPC_ID_LWAUX:
			REQUIRE3OPS
			LiftIndexedLoad(il, instruction, 4, addressSize_l, true, instruction->id == PPC_ID_LWAUX);
			break;

		case PPC_ID_LHBRX:
			REQUIRE3OPS
			ByteReversedLoad(il, instruction, 2, addressSize_l);
			break;

		case PPC_ID_LWBRX:
			REQUIRE3OPS
			ByteReversedLoad(il, instruction, 4, addressSize_l);
			break;

		case PPC_ID_LDBRX:
			REQUIRE3OPS
			ByteReversedLoad(il, instruction, 8, addressSize_l);
			break;

		case PPC_ID_STHBRX:
			REQUIRE3OPS
			ByteReversedStore(il, instruction, 2, addressSize_l);
			break;

		case PPC_ID_STWBRX:
			REQUIRE3OPS
			ByteReversedStore(il, instruction, 4, addressSize_l);
			break;

		case PPC_ID_STDBRX:
			REQUIRE3OPS
			ByteReversedStore(il, instruction, 8, addressSize_l);
			break;

		case PPC_ID_MFCTR: // move from ctr
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, il.Register(addressSize_l, PPC_REG_CTR)));
			break;

		case PPC_ID_MFLR: // move from link register
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, il.Register(addressSize_l, PPC_REG_LR)));
			break;

		case PPC_ID_MTCTR: // move to ctr
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_CTR, operToIL_a(il, oper0, addressSize_l)));
			break;

		case PPC_ID_MTLR: // move to link register
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_LR, operToIL_a(il, oper0, addressSize_l)));
			break;

		case PPC_ID_NEGx:
			LiftAddSub(il, instruction, addressSize_l);
			break;

		case PPC_ID_NOP:
		case PPC_ID_XNOP:
			il.AddInstruction(il.Nop());
			break;

		case PPC_ID_ORx:
		case PPC_ID_ORCx:
		case PPC_ID_NORx:
			REQUIRE3OPS
			ei0 = operToIL_a(il, oper2, addressSize_l);
			if (instruction->id == PPC_ID_ORCx)
				ei0 = il.Not(addressSize_l, ei0);
			ei0 = il.Or(addressSize_l, operToIL_a(il, oper1, addressSize_l), ei0);
			if (instruction->id == PPC_ID_NORx)
				ei0 = il.Not(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_ORIx:
		case PPC_ID_ORIS:
			REQUIRE3OPS
			if (instruction->id == PPC_ID_ORIS)
				ei0 = il.Const(addressSize_l, oper2->uimm << 16);
			else
				ei0 = il.Const(addressSize_l, oper2->uimm);
			ei0 = il.Or(addressSize_l, operToIL_a(il, oper1, addressSize_l), ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_XORx:
		case PPC_ID_EQVx:
			REQUIRE3OPS
			ei0 = il.Xor(addressSize_l,
				operToIL_a(il, oper1, addressSize_l),
				operToIL_a(il, oper2, addressSize_l)
			);
			if (instruction->id == PPC_ID_EQVx)
				ei0 = il.Not(addressSize_l, ei0);
			ei0 = il.SetRegister(addressSize_l, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_XORIx:
		case PPC_ID_XORIS:
			REQUIRE3OPS
			if (instruction->id == PPC_ID_XORIS)
				ei0 = il.Const(addressSize_l, oper2->uimm << 16);
			else
				ei0 = il.Const(addressSize_l, oper2->uimm);
			ei0 = il.SetRegister(
				addressSize_l,
				oper0->reg,
				il.Xor(addressSize_l,
					operToIL_a(il, oper1, addressSize_l),
					ei0
				)
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_SUBFx:
		case PPC_ID_SUBFCx:
		case PPC_ID_SUBFICx:
		case PPC_ID_SUBFEx:
		case PPC_ID_SUBFMEx:
		case PPC_ID_SUBFZEx:
			LiftAddSub(il, instruction, addressSize_l);
			break;

		case PPC_ID_STSWI:
			REQUIRE3OPS
			LiftStringWord(arch, il, instruction);
			break;

		case PPC_ID_STMW:
			REQUIRE2OPS
			for (i = oper0->reg; i <= PPC_REG_GPR31; ++i)
			{
				ei0 = il.Register(4, i); // source
				ei1 = operToIL(il, oper1, OTI_IMM_BIAS, (i-(oper0->reg))*4, addressSize_l);
				il.AddInstruction(
					il.Store(4,
						ei1,
						ei0
					)
				);
			}

			break;

		/* store half word [with update] */
		case PPC_ID_STB:
		case PPC_ID_STBU: /* store(size, addr, val) */
		case PPC_ID_VLE_SE_STB:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_STB)
				options = 0;

			REQUIRE2OPS
			ei0 = il.Store(1,
				operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				il.LowPart(1, operToIL_a(il, oper0, addressSize_l))
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STBU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/* store half word indexed [with update] */
		case PPC_ID_STBX:
		case PPC_ID_STBUX: /* store(size, addr, val) */
			REQUIRE3OPS
			ei0 = il.Store(1,
				il.Add(
					addressSize_l,
					operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
					operToIL_a(il, oper2, addressSize_l)),
				il.LowPart(1, operToIL_a(il, oper0, addressSize_l))
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STBUX) {
				ei0 = il.SetRegister(addressSize_l, oper1->reg,
					il.Add(addressSize_l, operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l))
				);
				il.AddInstruction(ei0);
			}

			break;

		/* store half word [with update] */
		case PPC_ID_STH:
		case PPC_ID_STHU: /* store(size, addr, val) */
		case PPC_ID_VLE_SE_STH:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_STH)
				options = 0;

			REQUIRE2OPS
			ei0 = il.Store(2,
				operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				il.LowPart(2, operToIL_a(il, oper0, addressSize_l))
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STHU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/* store half word indexed [with update] */
		case PPC_ID_STHX:
		case PPC_ID_STHUX: /* store(size, addr, val) */
			REQUIRE3OPS
			ei0 = il.Store(2,
				il.Add(
					addressSize_l,
					operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
					operToIL_a(il, oper2, addressSize_l)),
				il.LowPart(2, operToIL_a(il, oper0, addressSize_l))
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STHUX) {
				ei0 = il.SetRegister(addressSize_l, oper1->reg,
					il.Add(addressSize_l, operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l))
				);
				il.AddInstruction(ei0);
			}

			break;

		/* store word [with update] */
		case PPC_ID_STW:
		case PPC_ID_STWU: /* store(size, addr, val) */
		case PPC_ID_VLE_SE_STW:
		{
			// 16-bit VLE loads/stores treats r0 as a normal register
			uint32_t options = OTI_GPR0_ZERO;
			if (instruction->id == PPC_ID_VLE_SE_STW)
				options = 0;

			REQUIRE2OPS
			if (addressSize_l == 8)
			{
				ei0 = il.LowPart(4, operToIL_a(il, oper0, addressSize_l));
			}
			else if (addressSize_l == 4)
			{
				ei0 = operToIL(il, oper0);
			}

			ei0 = il.Store(4,
				operToIL(il, oper1, options, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				ei0
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STWU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;
		}

		/* store word indexed [with update] */
		case PPC_ID_STWX:
		case PPC_ID_STWUX: /* store(size, addr, val) */
			REQUIRE3OPS
			if (addressSize_l == 8)
			{
				ei0 = il.LowPart(4, operToIL_a(il, oper0, addressSize_l));
			}
			else if (addressSize_l == 4)
			{
				ei0 = operToIL(il, oper0);
			}
			ei0 = il.Store(4,
				il.Add(
					addressSize_l,
					operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
					operToIL_a(il, oper2, addressSize_l)),
				ei0
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STWUX) {
				ei0 = il.SetRegister(addressSize_l, oper1->reg,
					il.Add(addressSize_l, operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l))
				);
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STBCX:
			REQUIRE3OPS
			LiftStoreConditional(il, instruction, 1, addressSize_l);
			break;

		case PPC_ID_STHCX:
			REQUIRE3OPS
			LiftStoreConditional(il, instruction, 2, addressSize_l);
			break;

		case PPC_ID_STWCX:
			REQUIRE3OPS
			LiftStoreConditional(il, instruction, 4, addressSize_l);
			break;

		/* store double word [with update] */
		case PPC_ID_STD:
		case PPC_ID_STDU: /* store(size, addr, val) */
			REQUIRE2OPS
			ei0 = il.Store(8,
				operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_OPTIONS_DEFAULT, addressSize_l),
				operToIL_a(il, oper0, addressSize_l)
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STDU) {
				ei0 = il.SetRegister(8, oper1->mem.reg, operToIL_a(il, oper1, 8));
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STDX:
		case PPC_ID_STDUX: /* store(size, addr, val) */
			REQUIRE3OPS
			ei0 = il.Store(8,
				il.Add(addressSize_l, operToIL(il, oper1, OTI_GPR0_ZERO, 0, addressSize_l), operToIL_a(il, oper2, addressSize_l)),
				operToIL_a(il, oper0, 8)
			);
			il.AddInstruction(ei0);

			// if update, then rA gets updated address
			if(instruction->id == PPC_ID_STDUX) {
				ei0 = il.SetRegister(8, oper1->reg,
					il.Add(8, operToIL_a(il, oper1, 8), operToIL_a(il, oper2, 8))
				);
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STDCX:
			REQUIRE3OPS
			LiftStoreConditional(il, instruction, 8, addressSize_l);
			break;

		case PPC_ID_RLWIMIx:
			REQUIRE5OPS
			{
				uint32_t mask = genMask(oper3->uimm, oper4->uimm);

				ei0 = il.Register(4, oper1->reg);

				if (oper2->uimm != 0)
				{
					if ((mask & (~0u >> (32 - oper2->uimm))) == 0)
						ei0 = il.ShiftLeft(4, ei0, il.Const(4, oper2->uimm));
					else if ((mask & (~0u << oper2->uimm)) == 0)
						ei0 = il.LogicalShiftRight(4, ei0, il.Const(4, 32 - oper2->uimm));
					else
						ei0 = il.RotateLeft(4, ei0, il.Const(4, oper2->uimm));
				}

				ei0 = il.And(4, ei0, il.Const(4, mask));
				uint32_t invertMask = ~mask;
				ei0 = il.Or(4, il.And(4, il.Register(4, oper0->reg), il.Const(4, invertMask)), ei0);

				ei0 = il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}
			break;

		case PPC_ID_RLDIMIx:
		case PPC_ID_RLDICx:
			REQUIRE4OPS
			{
				uint64_t mask = 0;
				uint64_t sh = oper2->uimm;
				uint64_t mb = oper3 ? oper3->uimm : 0;
				uint64_t me = 63 - sh;
				mask = genMask64(mb, me);

				ei0 = il.Register(8, oper1->reg);

				if (sh != 0)
				{
					if ((mask & (~0ull >> (64 - sh))) == 0)
						ei0 = il.ShiftLeft(8, ei0, il.Const(8, sh));
					else if ((mask & (~0ull << sh)) == 0)
						ei0 = il.LogicalShiftRight(8, ei0, il.Const(8, 64 - sh));
					else
						ei0 = il.RotateLeft(8, ei0, il.Const(8, sh));
				}

				ei0 = il.And(8, ei0, il.Const(8, mask));
				if (instruction->id == PPC_ID_RLDIMIx)
				{
					uint64_t invertMask = ~mask;
					ei0 = il.Or(8, il.And(8, il.Register(8, oper0->reg), il.Const(8, invertMask)), ei0);
				}

				ei0 = il.SetRegister(8, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}
			break;

		case PPC_ID_RLWINMx:
			REQUIRE5OPS
			{
				uint32_t mask = genMask(oper3->uimm, oper4->uimm);

				ei0 = il.Register(4, oper1->reg);

				if (oper2->uimm != 0)
				{
					if ((mask & (~0u >> (32 - oper2->uimm))) == 0)
					{
						if (mask != 0xffffffff)
							ei0 = il.And(4, ei0, il.Const(4, mask >> oper2->uimm));

						ei0 = il.ShiftLeft(4, ei0, il.Const(4, oper2->uimm));
					}
					else if ((mask & (~0u << oper2->uimm)) == 0)
					{
						if (mask != 0xffffffff)
							ei0 = il.And(4, ei0, il.Const(4, mask << (32 - oper2->uimm)));

						ei0 = il.LogicalShiftRight(4, ei0, il.Const(4, 32 - oper2->uimm));
					}
					else
					{
						ei0 = il.RotateLeft(4, ei0, il.Const(4, oper2->uimm));

						if (mask != 0xffffffff)
							ei0 = il.And(4, ei0, il.Const(4, mask));
					}
				}
				else if (mask != 0xffffffff)
				{
					ei0 = il.And(4, ei0, il.Const(4, mask));
				}

				ei0 = il.SetRegister(4, oper0->reg, ei0,
						instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}
			break;

		case PPC_ID_RLDICRx:
		case PPC_ID_RLDICLx:
		case PPC_ID_EXTLDIx:
		case PPC_ID_EXTRDIx:
			REQUIRE4OPS
		case PPC_ID_CLRLDIx:
		case PPC_ID_CLRRDIx:
		// case PPC_ID_SLDIx:
		// case PPC_ID_SRDIx:
		case PPC_ID_ROTLDIx:
		case PPC_ID_ROTRDIx:
			REQUIRE3OPS
			{
				uint64_t mask = 0;
				uint64_t sh = oper2->uimm;
				uint64_t mb = oper3 ? oper3->uimm : 0;
				uint64_t me = oper3 ? oper3->uimm : 0;

				switch (instruction->id)
				{
				case PPC_ID_CLRRDIx: me = 63 - sh; sh = 0;
				// case PPC_ID_EXTLDIx:
				case PPC_ID_RLDICRx: mb = 0; break;
				case PPC_ID_EXTLDIx: sh = oper3->uimm; mb = 0; me = oper2->uimm - 1; break;

				case PPC_ID_CLRLDIx: mb = sh; sh = 0;
				// case PPC_ID_EXTRDIx:
				case PPC_ID_RLDICLx: me = 63; break;
				case PPC_ID_EXTRDIx: sh = oper2->uimm + oper3->uimm; mb = 64 - oper2->uimm; me = 63; break;

				case PPC_ID_SLDIx:   mb = 0;  me = 63 - sh; break;
				case PPC_ID_SRDIx:   mb = 64 - sh;  me = sh; break;

				case PPC_ID_ROTLDIx: mb = 0; me = 63; break;
				case PPC_ID_ROTRDIx: mb = 0; me = 63; sh = 64 - sh; break;
					default: // Impossible
					;
				}
				mask = genMask64(mb, me);

				ei0 = il.Register(8, oper1->reg);

				if (sh != 0)
				{
					if ((mask & (~0ull >> (64 - sh))) == 0)
					{
						if (mask != 0xffffffffffffffff)
							ei0 = il.And(8, ei0, il.Const(8, mask >> sh));

						ei0 = il.ShiftLeft(8, ei0, il.Const(8, sh));
					}
					else if ((mask & (~0ull << sh)) == 0)
					{
						if (mask != 0xffffffffffffffff)
							ei0 = il.And(8, ei0, il.Const(8, mask << (64 - sh)));

						ei0 = il.LogicalShiftRight(8, ei0, il.Const(8, 64 - sh));
					}
					else
					{
						ei0 = il.RotateLeft(8, ei0, il.Const(8, sh));

						if (mask != 0xffffffffffffffff)
							ei0 = il.And(8, ei0, il.Const(8, mask));
					}
				}
				else if (mask != 0xffffffffffffffff)
				{
					ei0 = il.And(8, ei0, il.Const(8, mask));
				}

				ei0 = il.SetRegister(8, oper0->reg, ei0,
						instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}
			break;

		case PPC_ID_SLDIx:
			opSize = 8;
		case PPC_ID_SLWIx:
			REQUIRE3OPS
			ei0 = il.Const(opSize, oper2->uimm);           // amt: shift amount
			ei1 = il.Register(opSize, oper1->reg);        //  rS: reg to be shifted
			ei0 = il.ShiftLeft(opSize, ei1, ei0);         // (rS << amt)
			ei0 = il.SetRegister(opSize, oper0->reg, ei0, // rD = (rs << amt)
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_SRDIx:
			opSize = 8;
		case PPC_ID_SRWIx:
			REQUIRE3OPS
			ei0 = il.Const(opSize, oper2->uimm);           // amt: shift amount
			ei1 = il.Register(opSize, oper1->reg);        //  rS: reg to be shifted
			ei0 = il.LogicalShiftRight(opSize, ei1, ei0);        // (rS << amt)
			ei0 = il.SetRegister(opSize, oper0->reg, ei0, // rD = (rs << amt)
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_CLRRWIx:
			REQUIRE3OPS
			ei0 = il.Const(opSize, (uint32_t)(0xffffffff << (oper2->uimm)));
			ei1 = il.Register(opSize, oper1->reg);
			ei0 = il.And(opSize, ei1, ei0);
			ei0 = il.SetRegister(opSize, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		// case PPC_ID_CLRLDIx:
		// 	opSize = 8;
		case PPC_ID_CLRLWIx:
			REQUIRE3OPS
			switch (instruction->id)
			{
			case PPC_ID_CLRLDIx:
				ei0 = il.Const(opSize, (uint64_t)(0xffff'ffff'ffff'ffff >> oper2->uimm));
				break;

			case PPC_ID_CLRLWIx:
				ei0 = il.Const(opSize, (uint32_t)(0xffffffff >> oper2->uimm));
				break;
			default: // Impossible
				;
			}
			ei1 = il.Register(opSize, oper1->reg);
			ei0 = il.And(opSize, ei1, ei0);
			ei0 = il.SetRegister(opSize, oper0->reg, ei0,
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
			il.AddInstruction(ei0);
			break;

		// case PPC_ID_CLRLWIx:
		// 	REQUIRE3OPS
		// 	ei0 = il.Const(4, (uint32_t) (0xffffffff >> oper2->uimm));
		// 	ei1 = il.Register(4, oper1->reg);
		// 	ei0 = il.And(4, ei1, ei0);
		// 	ei0 = il.SetRegister(4, oper0->reg, ei0,
		// 			instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
		// 	);
		// 	il.AddInstruction(ei0);
		// 	break;

		case PPC_ID_ROTLWIx:
			REQUIRE3OPS
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.RotateLeft(4, ei0, il.Const(4, oper2->uimm));
			ei0 = il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_RLDCLx:
		case PPC_ID_RLDCRx:
			REQUIRE4OPS;
		case PPC_ID_ROTLDx:
			REQUIRE3OPS;
			{
				uint64_t mask = 0;
				uint64_t mx = oper3 ? oper3->uimm : 0;
				if (instruction->id == PPC_ID_RLDCRx)
					mask = genMask64(0, mx);
				else
					mask = genMask64(mx, 63);

				ei0 = il.Register(8, oper1->reg);
				ei0 = il.RotateLeft(8, il.Register(8, oper2->reg), ei0);
				if (mask != 0xffffffffffffffff)
					ei0 = il.And(8, ei0, il.Const(8, mask));
				ei0 = il.SetRegister(8, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}

		case PPC_ID_ROTLWx:
		case PPC_ID_RLWNMx:
			REQUIRE3OPS
			{
				uint32_t mask = 0xffffffff;
				if (instruction->id == PPC_ID_RLWNMx)
				{
					REQUIRE5OPS
					mask = genMask(oper3->uimm, oper4->uimm);
				}
				ei0 = il.Register(4, oper1->reg);
				ei1 = il.Register(4, oper2->reg);
				ei1 = il.And(4, ei1, il.Const(4, 0x1f));
				ei0 = il.RotateLeft(4, ei0, ei1);
				if (mask != 0xffffffff)
					ei0 = il.And(4, ei0, il.Const(4, mask));
				ei0 = il.SetRegister(4, oper0->reg, ei0,
						instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
				);
				il.AddInstruction(ei0);
			}
			break;


		case PPC_ID_SLWx:
		case PPC_ID_SRWx:
			REQUIRE3OPS
			ei0 = il.Register(4, oper1->reg);
			// permit bit 26 to survive to enable clearing the whole register
			ei1 = il.And(4, il.Register(4, oper2->reg), il.Const(4, 0x3f));
			if (instruction->id == PPC_ID_SLWx)
				ei0 = il.ShiftLeft(4, ei0, ei1);
			else
				ei0 = il.LogicalShiftRight(4, ei0, ei1);
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			break;

		case PPC_ID_SLDx:
		case PPC_ID_SRDx:
			REQUIRE3OPS
			ei0 = il.Register(8, oper1->reg);
			// permit bit 25 to survive to enable clearing the whole register
			ei1 = il.And(8, il.Register(8, oper2->reg), il.Const(8, 0x7f));
			if (instruction->id == PPC_ID_SLDx)
				ei0 = il.ShiftLeft(8, ei0, ei1);
			else
				ei0 = il.LogicalShiftRight(8, ei0, ei1);
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			break;

		case PPC_ID_SRAWx:
		case PPC_ID_SRAWIx:
		case PPC_ID_SRADx:
		case PPC_ID_SRADIx:
			REQUIRE3OPS
			LiftArithmeticShift(il, instruction, addressSize_l);
			break;

		case PPC_ID_MULLWx:
			REQUIRE3OPS
			InvalidateLegacyOverflow(il, instruction);
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.MultDoublePrecUnsigned(4, ei0, il.Register(4, oper2->reg));
			ei0 = il.LowPart(4, ei0);
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			if (instruction->flags.rc)
				il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
			break;

		case PPC_ID_MULLI:
			REQUIRE3OPS
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.MultDoublePrecUnsigned(4, ei0, il.Const(4, oper2->uimm));
			ei0 = il.LowPart(4, ei0);
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0));
			break;

		case PPC_ID_MULHWx:
			REQUIRE3OPS
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.MultDoublePrecSigned(4, ei0, il.Register(4, oper2->reg));
			ei0 = il.LowPart(4, il.LogicalShiftRight(8, ei0, il.Const(1, 32)));
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			break;

		case PPC_ID_MULHWUx:
			REQUIRE3OPS
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.MultDoublePrecUnsigned(4, ei0, il.Register(4, oper2->reg));
			ei0 = il.LowPart(4, il.LogicalShiftRight(8, ei0, il.Const(1, 32)));
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			break;

		case PPC_ID_DIVWx:
			REQUIRE3OPS
			InvalidateLegacyOverflow(il, instruction);
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.DivSigned(4, ei0, il.Register(4, oper2->reg));
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			if (instruction->flags.rc)
				il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
			break;

		case PPC_ID_DIVWUx:
			REQUIRE3OPS
			InvalidateLegacyOverflow(il, instruction);
			ei0 = il.Register(4, oper1->reg);
			ei0 = il.DivUnsigned(4, ei0, il.Register(4, oper2->reg));
			il.AddInstruction(il.SetRegister(4, oper0->reg, ei0,
					instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0
			));
			if (instruction->flags.rc)
				il.AddInstruction(il.SetFlag(IL_FLAG_SO, il.Flag(IL_FLAG_XER_SO)));
			break;

		case PPC_ID_MULLDx:
			REQUIRE3OPS
			LiftMultiply(il, instruction, false, true);
			break;

		case PPC_ID_MULHDx:
			REQUIRE3OPS
			LiftMultiply(il, instruction, true, true);
			break;

		case PPC_ID_MULHDUx:
			REQUIRE3OPS
			LiftMultiply(il, instruction, true, false);
			break;

		case PPC_ID_DIVDx:
			REQUIRE3OPS
			LiftDivide(il, instruction, 8, true);
			break;

		case PPC_ID_DIVDUx:
			REQUIRE3OPS
			LiftDivide(il, instruction, 8, false);
			break;

		case PPC_ID_DIVWEx:
			REQUIRE3OPS
			LiftExtendedDivide(il, instruction, 4, addressSize_l, true);
			break;

		case PPC_ID_DIVWEUx:
			REQUIRE3OPS
			LiftExtendedDivide(il, instruction, 4, addressSize_l, false);
			break;

		case PPC_ID_DIVDEx:
			REQUIRE3OPS
			LiftExtendedDivide(il, instruction, 8, addressSize_l, true);
			break;

		case PPC_ID_DIVDEUx:
			REQUIRE3OPS
			LiftExtendedDivide(il, instruction, 8, addressSize_l, false);
			break;

		case PPC_ID_EXTSWSLIx:
			REQUIRE3OPS
			ei0 = il.SignExtend(8, il.Register(4, oper1->reg));
			ei0 = il.ShiftLeft(8, ei0, il.Const(1, oper2->uimm));
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0));
			if (instruction->flags.rc)
				RecordCR0(il, oper0->reg, 8);
			break;

		case PPC_ID_SETB:
		{
			REQUIRE2OPS
			uint32_t crf = oper1->reg - PPC_REG_CRF0;
			ei0 = il.Sub(addressSize_l,
				il.BoolToInt(addressSize_l, il.And(0, il.Flag(4*crf + IL_FLAG_GT), il.Not(0, il.Flag(4*crf + IL_FLAG_LT)))),
				il.BoolToInt(addressSize_l, il.Flag(4*crf + IL_FLAG_LT)));
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, ei0));
			break;
		}

		case PPC_ID_SYNC:
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_SYNC, {}));
			break;

		case PPC_ID_LWSYNC:
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_LWSYNC, {}));
			break;

		case PPC_ID_PTESYNC:
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_PTESYNC, {}));
			break;

		case PPC_ID_EIEIO:
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_EIEIO, {}));
			break;

		case PPC_ID_ISYNC:
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_ISYNC, {}));
			break;

		case PPC_ID_MBAR:
			REQUIRE1OP
			il.AddInstruction(il.Intrinsic({}, PPC_INTRIN_MBAR, {il.Const(4, oper0->uimm)}));
			break;

		case PPC_ID_DCBZ:
		case PPC_ID_DCBZL:
		case PPC_ID_DCBF:
		case PPC_ID_DCBFL:
		case PPC_ID_DCBFLP:
		case PPC_ID_DCBST:
		case PPC_ID_DCBI:
		case PPC_ID_ICBI:
		{
			REQUIRE2OPS
			uint32_t intrin;
			switch (instruction->id)
			{
				case PPC_ID_DCBZ:  intrin = PPC_INTRIN_DCBZ; break;
				case PPC_ID_DCBZL: intrin = PPC_INTRIN_DCBZL; break;
				case PPC_ID_DCBF:
				case PPC_ID_DCBFL:
				case PPC_ID_DCBFLP: intrin = PPC_INTRIN_DCBF; break;
				case PPC_ID_DCBST: intrin = PPC_INTRIN_DCBST; break;
				case PPC_ID_DCBI:  intrin = PPC_INTRIN_DCBI; break;
				default:           intrin = PPC_INTRIN_ICBI; break;
			}

			vector<ExprId> inputs{il.Add(addressSize_l,
				operToIL(il, oper0, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				operToIL_a(il, oper1, addressSize_l))};
			if (intrin == PPC_INTRIN_DCBF)
				inputs.push_back(il.Const(4, instruction->id == PPC_ID_DCBFL ? 1
					: instruction->id == PPC_ID_DCBFLP ? 3 : instruction->numOperands > 2 ? oper2->uimm : 0));
			il.AddInstruction(il.Intrinsic({}, intrin, inputs));
			break;
		}

		case PPC_ID_DCBT:
		case PPC_ID_DCBTT:
		case PPC_ID_DCBTST:
		case PPC_ID_DCBTSTT:
		case PPC_ID_DCBA:
			il.AddInstruction(il.Nop());
			break;

		case PPC_ID_POPCNTB:
		case PPC_ID_POPCNTW:
		case PPC_ID_POPCNTD:
		{
			REQUIRE2OPS
			uint32_t intrin;
			switch (instruction->id)
			{
				case PPC_ID_POPCNTB: intrin = PPC_INTRIN_POPCNTB; break;
				case PPC_ID_POPCNTW: intrin = PPC_INTRIN_POPCNTW; break;
				default:             intrin = PPC_INTRIN_POPCNTD; break;
			}

			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				intrin, {operToIL_a(il, oper1, addressSize_l)}));
			break;
		}

		case PPC_ID_CMPB:
			REQUIRE3OPS
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				PPC_INTRIN_CMPB,
				{operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l)}));
			break;

		case PPC_ID_BPERMD:
			REQUIRE3OPS
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				PPC_INTRIN_BPERMD,
				{operToIL_a(il, oper1, 8), operToIL_a(il, oper2, 8)}));
			break;

		case PPC_ID_DARN:
			REQUIRE2OPS
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				PPC_INTRIN_DARN, {il.Const(4, oper1->uimm)}));
			break;

		case PPC_ID_MFTB:
			REQUIRE1OP
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				PPC_INTRIN_MFTB, {}));
			break;

		case PPC_ID_MFTBU:
			REQUIRE1OP
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				PPC_INTRIN_MFTBU, {}));
			break;

		case PPC_ID_MFFSx:
		case PPC_ID_MFFSL:
			REQUIRE1OP
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg)},
				instruction->id == PPC_ID_MFFSx ? PPC_INTRIN_MFFS : PPC_INTRIN_MFFSL,
				{il.Register(8, PPC_REG_FPSCR)}));
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_MFFSCE:
		case PPC_ID_MFFSCDRN:
		case PPC_ID_MFFSCDRNI:
		case PPC_ID_MFFSCRN:
		case PPC_ID_MFFSCRNI:
		{
			REQUIRE1OP
			uint32_t intrinsic = PPC_INTRIN_MFFSCE;
			switch (instruction->id)
			{
			case PPC_ID_MFFSCDRN: intrinsic = PPC_INTRIN_MFFSCDRN; break;
			case PPC_ID_MFFSCDRNI: intrinsic = PPC_INTRIN_MFFSCDRNI; break;
			case PPC_ID_MFFSCRN: intrinsic = PPC_INTRIN_MFFSCRN; break;
			case PPC_ID_MFFSCRNI: intrinsic = PPC_INTRIN_MFFSCRNI; break;
			default: break;
			}
			vector<ExprId> inputs{il.Register(8, PPC_REG_FPSCR)};
			if (instruction->id != PPC_ID_MFFSCE)
			{
				REQUIRE2OPS
				inputs.push_back(oper1->cls == PPC_OP_UIMM ? il.Const(4, oper1->uimm) : il.Register(8, oper1->reg));
			}
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(oper0->reg),
				RegisterOrFlag::Register(PPC_REG_FPSCR)}, intrinsic, inputs));
			break;
		}

		case PPC_ID_MTFSFIx:
			REQUIRE2OPS
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(PPC_REG_FPSCR)}, PPC_INTRIN_MTFSFI,
				{il.Register(8, PPC_REG_FPSCR), il.Const(4, oper0->reg - PPC_REG_CRF0),
				 il.Const(4, oper1->uimm), il.Const(4, instruction->numOperands > 2 ? oper2->uimm : 0)}));
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_MCRFS:
		{
			REQUIRE2OPS
			uint32_t flagBase = 4 * (oper0->reg - PPC_REG_CRF0);
			vector<RegisterOrFlag> outputs;
			for (uint32_t bit = 0; bit < 4; bit++)
				outputs.push_back(RegisterOrFlag::Flag(flagBase + bit));
			outputs.push_back(RegisterOrFlag::Register(PPC_REG_FPSCR));
			il.AddInstruction(il.Intrinsic(outputs, PPC_INTRIN_MCRFS,
				{il.Register(8, PPC_REG_FPSCR), il.Const(4, oper1->reg - PPC_REG_CRF0)}));
			break;
		}

		case PPC_ID_MTFSFx:
			REQUIRE2OPS
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(PPC_REG_FPSCR)}, PPC_INTRIN_MTFSF,
				{il.Register(8, PPC_REG_FPSCR), il.Const(4, oper0->uimm), operToIL_a(il, oper1, 8),
				 il.Const(4, instruction->numOperands > 2 ? oper2->uimm : 0),
				 il.Const(4, instruction->numOperands > 3 ? oper3->uimm : 0)}));
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_MTFSB0x:
		case PPC_ID_MTFSB1x:
			REQUIRE1OP
			il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(PPC_REG_FPSCR)},
				instruction->id == PPC_ID_MTFSB0x ? PPC_INTRIN_MTFSB0 : PPC_INTRIN_MTFSB1,
				{il.Register(8, PPC_REG_FPSCR), il.Const(4, oper0->uimm)}));
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_MFXER:
			REQUIRE1OP
			ei0 = ReadXER(il);
			if (addressSize_l == 8)
				ei0 = il.ZeroExtend(8, ei0);
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, ei0));
			break;

		case PPC_ID_MTXER:
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(4, PPC_REG_XER, operToIL(il, oper0)));
			WriteXERFlags(il, oper0->reg);
			break;

		case PPC_ID_MCRXR:
		case PPC_ID_MCRXRX:
		{
			REQUIRE1OP
			uint32_t flagBase = 4 * (oper0->reg - PPC_REG_CRF0);
			if (instruction->id == PPC_ID_MCRXR)
			{
				il.AddInstruction(il.SetFlag(flagBase, il.Flag(IL_FLAG_XER_SO)));
				il.AddInstruction(il.SetFlag(flagBase + 1, il.Flag(IL_FLAG_XER_OV)));
				il.AddInstruction(il.SetFlag(flagBase + 2, il.Flag(IL_FLAG_XER_CA)));
				il.AddInstruction(il.SetFlag(flagBase + 3, il.Const(0, 0)));
				il.AddInstruction(il.SetFlag(IL_FLAG_XER_SO, il.Const(0, 0)));
				il.AddInstruction(il.SetFlag(IL_FLAG_XER_OV, il.Const(0, 0)));
				il.AddInstruction(il.SetFlag(IL_FLAG_XER_CA, il.Const(0, 0)));
			}
			else
			{
				il.AddInstruction(il.SetFlag(flagBase, il.Flag(IL_FLAG_XER_OV)));
				il.AddInstruction(il.SetFlag(flagBase + 1,
					il.TestBit(4, il.Register(4, PPC_REG_XER), il.Const(1, 19))));
				il.AddInstruction(il.SetFlag(flagBase + 2, il.Flag(IL_FLAG_XER_CA)));
				il.AddInstruction(il.SetFlag(flagBase + 3,
					il.TestBit(4, il.Register(4, PPC_REG_XER), il.Const(1, 18))));
			}
			break;
		}

		case PPC_ID_MODSW:
			REQUIRE3OPS
			LiftWordModulo(il, instruction, addressSize_l, true);
			break;

		case PPC_ID_MODUW:
			REQUIRE3OPS
			LiftWordModulo(il, instruction, addressSize_l, false);
			break;

		case PPC_ID_MODSD:
			REQUIRE3OPS
			ei0 = il.ModSigned(8, il.Register(8, oper1->reg), il.Register(8, oper2->reg));
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0));
			break;

		case PPC_ID_MODUD:
			REQUIRE3OPS
			ei0 = il.ModUnsigned(8, il.Register(8, oper1->reg), il.Register(8, oper2->reg));
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0));
			break;

		case PPC_ID_LNIA:
			REQUIRE1OP
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg,
				il.ConstPointer(addressSize_l, addr + 4)));
			break;

		case PPC_ID_ADDPCIS:
			REQUIRE2OPS
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg,
				il.ConstPointer(addressSize_l,
					addr + 4 + (int64_t)(int32_t)((uint32_t)oper1->uimm << 16))));
			break;

		case PPC_ID_MRx: /* move register */
			REQUIRE2OPS
			ei0 = il.SetRegister(addressSize_l, oper0->reg, operToIL_a(il, oper1, addressSize_l),
				instruction->flags.rc ? IL_FLAGWRITE_CR0_S : 0);
			il.AddInstruction(ei0);
			break;

		case PPC_ID_SC:
			il.AddInstruction(il.SystemCall());
			break;

		case PPC_ID_VLE_E_LDVGPRW:
		case PPC_ID_VLE_E_LDVSPRW:
		case PPC_ID_VLE_E_LDVSRRW:
		case PPC_ID_VLE_E_LDVCSRRW:
		case PPC_ID_VLE_E_LDVDSRRW:
		case PPC_ID_VLE_E_LDVMCSRRW:
		case PPC_ID_VLE_E_STMVGPRW:
		case PPC_ID_VLE_E_STMVSPRW:
		case PPC_ID_VLE_E_STMVSRRW:
		case PPC_ID_VLE_E_STMVCSRRW:
		case PPC_ID_VLE_E_STMVDSRRW:
		case PPC_ID_VLE_E_STMVMCSRRW:
			REQUIRE1OP
			LiftVleContextTransfer(il, instruction);
			break;

		case PPC_ID_RFI:
		case PPC_ID_RFCI:
		case PPC_ID_RFDI:
		case PPC_ID_RFMCI:
			if (decodeFlags & DECODE_FLAGS_VLE)
			{
				uint32_t savedPC = PPC_REG_SRR0;
				if (instruction->id == PPC_ID_RFCI)
					savedPC = PPC_REG_CSRR0;
				else if (instruction->id == PPC_ID_RFDI)
					savedPC = PPC_REG_DSRR0;
				else if (instruction->id == PPC_ID_RFMCI)
					savedPC = PPC_REG_MCSRR0;
				il.AddInstruction(il.SetRegister(4, PPC_REG_MSR, il.Register(4, savedPC + 1)));
				// Resume the interrupted context, rather than returning to a caller.
				il.AddInstruction(il.Jump(il.And(4, il.Register(4, savedPC), il.Const(4, 0xfffffffe))));
				return false;
			}
			[[fallthrough]];
		case PPC_ID_RFID:
		case PPC_ID_HRFID:
		case PPC_ID_RFEBB:
			// Return state is restored from exception context, which is not yet
			// modeled. Invalidate MSR rather than claiming it is preserved.
			il.AddInstruction(il.SetRegister(addressSize_l, PPC_REG_MSR, il.Unimplemented()));
			il.AddInstruction(il.Return(il.Unimplemented()));
			break;

		case PPC_ID_VLE_SE_ILLEGAL:
			il.AddInstruction(il.Trap(0));
			return false;

		case PPC_ID_TD:
		case PPC_ID_TDI:
		case PPC_ID_TDEQ:
		case PPC_ID_TDEQI:
		case PPC_ID_TDGT:
		case PPC_ID_TDGTI:
		case PPC_ID_TDLGT:
		case PPC_ID_TDLGTI:
		case PPC_ID_TDLLT:
		case PPC_ID_TDLLTI:
		case PPC_ID_TDLT:
		case PPC_ID_TDLTI:
		case PPC_ID_TDNE:
		case PPC_ID_TDNEI:
		case PPC_ID_TDU:
		case PPC_ID_TDUI:
			LiftTrap(il, instruction, 8);
			break;

		case PPC_ID_TW:
		case PPC_ID_TWI:
		case PPC_ID_TWEQ:
		case PPC_ID_TWEQI:
		case PPC_ID_TWGT:
		case PPC_ID_TWGTI:
		case PPC_ID_TWGEI:
		case PPC_ID_TWLEI:
		case PPC_ID_TWLLEI:
		case PPC_ID_TWLGT:
		case PPC_ID_TWLGTI:
		case PPC_ID_TWLLT:
		case PPC_ID_TWLLTI:
		case PPC_ID_TWLT:
		case PPC_ID_TWLTI:
		case PPC_ID_TWNE:
		case PPC_ID_TWNEI:
		case PPC_ID_TWU:
		case PPC_ID_TWUI:
		case PPC_ID_TRAP:
			LiftTrap(il, instruction, 4);
			break;

		// Scalar EFS uses raw 32-bit GPR values and SPEFSCR, not native
		// floating-point operations or FPSCR. Stateful intrinsics preserve
		// instruction-specific rounding, exceptions, and writeback behavior.
		// Even sign-bit operations can signal invalid and suppress writeback.
		case PPC_ID_SPE_EFSABS:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSABS);
			break;

		case PPC_ID_SPE_EFSNABS:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSNABS);
			break;

		case PPC_ID_SPE_EFSNEG:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSNEG);
			break;

		case PPC_ID_SPE_EFSADD:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSADD);
			break;

		case PPC_ID_SPE_EFSSUB:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSSUB);
			break;

		case PPC_ID_SPE_EFSMUL:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSMUL);
			break;

		case PPC_ID_SPE_EFSDIV:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSDIV);
			break;

		case PPC_ID_SPE_EFSMADD:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSMADD);
			break;

		case PPC_ID_SPE_EFSMSUB:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSMSUB);
			break;

		case PPC_ID_SPE_EFSNMADD:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSNMADD);
			break;

		case PPC_ID_SPE_EFSNMSUB:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSNMSUB);
			break;

		case PPC_ID_SPE_EFSMAX:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSMAX);
			break;

		case PPC_ID_SPE_EFSMIN:
			REQUIRE3OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSMIN);
			break;

		case PPC_ID_SPE_EFSSQRT:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSSQRT);
			break;

		case PPC_ID_SPE_EFSCFSI:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCFSI);
			break;

		case PPC_ID_SPE_EFSCFUI:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCFUI);
			break;

		case PPC_ID_SPE_EFSCTSI:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTSI);
			break;

		case PPC_ID_SPE_EFSCTSIZ:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTSIZ);
			break;

		case PPC_ID_SPE_EFSCTUI:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTUI);
			break;

		case PPC_ID_SPE_EFSCTUIZ:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTUIZ);
			break;

		// e200z759n3CRM Rev. 2, Ch. 5, pp. 157, 159, 166, 169:
		// Fractional conversions use low-word RB and FRMC.
		case PPC_ID_SPE_EFSCFSF:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCFSF);
			break;

		case PPC_ID_SPE_EFSCFUF:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCFUF);
			break;

		case PPC_ID_SPE_EFSCTSF:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTSF);
			break;

		case PPC_ID_SPE_EFSCTUF:
			REQUIRE2OPS
			LiftScalarEFS(il, instruction, PPC_INTRIN_EFSCTUF);
			break;

		// EFS predicates have instruction-specific state effects due to
		// encodings that preclude using "normal" IEEE FP comparisons.
		case PPC_ID_SPE_EFSCMPEQ:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSCMPEQ);
			break;

		case PPC_ID_SPE_EFSCMPGT:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSCMPGT);
			break;

		case PPC_ID_SPE_EFSCMPLT:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSCMPLT);
			break;

		case PPC_ID_SPE_EFSTSTEQ:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSTSTEQ);
			break;

		case PPC_ID_SPE_EFSTSTGT:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSTSTGT);
			break;

		case PPC_ID_SPE_EFSTSTLT:
			REQUIRE3OPS
			LiftEFSCompare(il, instruction, PPC_INTRIN_EFSTSTLT);
			break;

		// =====================================
		// =====FLOATING POINT INSTRUCTIONS=====
		// =====================================

		case PPC_ID_FADDx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FADD);
			break;

		case PPC_ID_FADDSx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FADDS);
			break;

		case PPC_ID_FSUBx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FSUB);
			break;

		case PPC_ID_FSUBSx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FSUBS);
			break;

		case PPC_ID_FCMPU:
		case PPC_ID_FCMPO:
			REQUIRE3OPS
			LiftFloatCompare(il, instruction);
			break;

		case PPC_ID_FMRx:
			REQUIRE2OPS
			ei0 = il.SetRegister(8, oper0->reg, operToIL_a(il, oper1,  8));
			il.AddInstruction(ei0);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_FSQRTx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FSQRT);
			break;

		case PPC_ID_FSQRTSx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FSQRTS);
			break;

		case PPC_ID_FRINx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRIN);
			break;

		case PPC_ID_FRIZx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRIZ);
			break;

		case PPC_ID_FRIPx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRIP);
			break;

		case PPC_ID_FRIMx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRIM);
			break;

		// Preserve unsignedness, rounding mode, exceptions and FPR packaging.
		case PPC_ID_FCTIWx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIW);
			break;
		case PPC_ID_FCTIWZx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIWZ);
			break;

		case PPC_ID_FCTIWUx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIWU);
			break;
		case PPC_ID_FCTIWUZx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIWUZ);
			break;

		case PPC_ID_FCTIDx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTID);
			break;
		case PPC_ID_FCTIDZx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIDZ);
			break;
		case PPC_ID_FCTIDUx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIDU);
			break;
		case PPC_ID_FCTIDUZx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCTIDUZ);
			break;

		case PPC_ID_FCFIDx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCFID);
			break;
		case PPC_ID_FCFIDUx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCFIDU);
			break;

		case PPC_ID_FCFIDSx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCFIDS);
			break;
		case PPC_ID_FCFIDUSx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FCFIDUS);
			break;

		case PPC_ID_FCPSGNx:
			REQUIRE3OPS
			ei0 = il.Or(8,
				il.And(8, operToIL_a(il, oper1, 8), il.Const(8, 0x8000000000000000ULL)),
				il.And(8, operToIL_a(il, oper2, 8), il.Const(8, 0x7fffffffffffffffULL)));
			ei0 = il.SetRegister(8, oper0->reg, ei0);
			il.AddInstruction(ei0);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_FSELx:
		{
			REQUIRE4OPS
			LowLevelILLabel selTrue, selFalse, selDone;
			il.AddInstruction(il.If(
				il.FloatCompareGreaterEqual(8, operToIL_a(il, oper1, 8), il.FloatConstDouble(0.0)),
				selTrue, selFalse));
			il.MarkLabel(selTrue);
			il.AddInstruction(il.SetRegister(8, oper0->reg, operToIL_a(il, oper2, 8)));
			il.AddInstruction(il.Goto(selDone));
			il.MarkLabel(selFalse);
			il.AddInstruction(il.SetRegister(8, oper0->reg, operToIL_a(il, oper3, 8)));
			il.MarkLabel(selDone);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;
		}

		case PPC_ID_STFS:
		case PPC_ID_STFSU:
			REQUIRE2OPS
			ei0 = SingleBits(il, operToIL_a(il, oper0, 8));
			ei0 = il.Store(4, operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l), ei0);
			il.AddInstruction(ei0);

			if (instruction->id == PPC_ID_STFSU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STFSX:
		case PPC_ID_STFSUX:
			REQUIRE3OPS
			ei0 = SingleBits(il, operToIL_a(il, oper0, 8));
			ei1 = il.Add(addressSize_l,
				operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				operToIL_a(il, oper2, addressSize_l));
			ei0 = il.Store(4, ei1, ei0);
			il.AddInstruction(ei0);

			if (instruction->id == PPC_ID_STFSUX) {
				ei0 = il.SetRegister(addressSize_l, oper1->reg,
					il.Add(addressSize_l, operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l)));
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STFD:
		case PPC_ID_STFDU:
			REQUIRE2OPS
			ei0 = il.Store(8, operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				operToIL_a(il, oper0, 8));
			il.AddInstruction(ei0);

			if (instruction->id == PPC_ID_STFDU) {
				ei0 = il.SetRegister(addressSize_l, oper1->mem.reg, operToIL_a(il, oper1, addressSize_l));
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STFDX:
		case PPC_ID_STFDUX:
			REQUIRE3OPS
			ei0 = il.Store(8,
				il.Add(addressSize_l,
					operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
					operToIL_a(il, oper2, addressSize_l)),
				operToIL_a(il, oper0, 8));
			il.AddInstruction(ei0);

			if (instruction->id == PPC_ID_STFDUX) {
				ei0 = il.SetRegister(addressSize_l, oper1->reg,
					il.Add(addressSize_l, operToIL_a(il, oper1, addressSize_l), operToIL_a(il, oper2, addressSize_l)));
				il.AddInstruction(ei0);
			}

			break;

		case PPC_ID_STFIWX:
			REQUIRE3OPS
			il.AddInstruction(il.Store(4,
				il.Add(addressSize_l,
					operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
					operToIL_a(il, oper2, addressSize_l)),
				il.LowPart(4, operToIL_a(il, oper0, 8))));
			break;

		case PPC_ID_LFS:
			REQUIRE2OPS
			// ei0 = operToIL(il, oper1); // d(rA) or 0
		    // ei0 = il.Load(4, ei0);                    // [d(rA)]
		    // ei0 = il.SetRegister(4, oper0->reg, ei0); // rD = [d(rA)]
		    // // ei1 = il.IntToFloat(4, ei0);
		    // il.AddInstruction(ei1);

			// alternatively, do it the way arm64 does it
			load_float(il, 4, oper0, oper1, 0, false, addressSize_l);
			break;

		case PPC_ID_LFSX:
			REQUIRE3OPS
			// ei0 = il.Add(4, operToIL(il, oper1), operToIL(il, oper2));
			// ei0 = il.Load(4, ei0);
			// ei0 = il.Operand(1, ei0);
			// ei0 = il.FloatConvert(4, ei0);
			// ei0 = il.SetRegister(4, oper0->reg, ei0);
			// // alternatively, do it the way arm64 does it
			// il.AddInstruction(ei0);

			load_float(il, 4, oper0, oper1, oper2, false, addressSize_l);
			break;

		case PPC_ID_LFSU:
			REQUIRE2OPS
			load_float(il, 4, oper0, oper1, 0, true, addressSize_l);
			break;

		case PPC_ID_LFSUX:
			REQUIRE3OPS
			load_float(il, 4, oper0, oper1, oper2, true, addressSize_l);
			break;

		case PPC_ID_LFD:
			REQUIRE2OPS
			// ei0 = operToIL(il, oper1); // d(rA) or 0
		    // ei0 = il.Load(8, ei0);                    // [d(rA)]
		    // ei0 = il.SetRegister(8, oper0->reg, ei0); // rD = [d(rA)]
		    // il.AddInstruction(ei0);

			// same as lfs
			load_float(il, 8, oper0, oper1, 0, false, addressSize_l);
			break;

		case PPC_ID_LFDX:
			REQUIRE3OPS
			load_float(il, 8, oper0, oper1, oper2, false, addressSize_l);
			break;

		case PPC_ID_LFDU:
			REQUIRE2OPS
			load_float(il, 8, oper0, oper1, 0, true, addressSize_l);
			break;

		case PPC_ID_LFDUX:
			REQUIRE3OPS
			load_float(il, 8, oper0, oper1, oper2, true, addressSize_l);
			break;

		case PPC_ID_LFIWAX:
		case PPC_ID_LFIWZX:
			REQUIRE3OPS
			ei0 = il.Load(4, il.Add(addressSize_l,
				operToIL(il, oper1, OTI_GPR0_ZERO, PPC_IL_EXTRA_DEFAULT, addressSize_l),
				operToIL_a(il, oper2, addressSize_l)));
			if (instruction->id == PPC_ID_LFIWAX)
				ei0 = il.SignExtend(8, ei0);
			else
				ei0 = il.ZeroExtend(8, ei0);
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0));
			break;

		case PPC_ID_FMULx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMUL);
			break;

		case PPC_ID_FMULSx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMULS);
			break;

		case PPC_ID_FDIVx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FDIV);
			break;

		case PPC_ID_FDIVSx:
			REQUIRE3OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FDIVS);
			break;

		case PPC_ID_FMADDx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMADD);
			break;

		case PPC_ID_FMADDSx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMADDS);
			break;

		case PPC_ID_FMSUBx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMSUB);
			break;

		case PPC_ID_FMSUBSx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FMSUBS);
			break;

		case PPC_ID_FNEGx:
			REQUIRE2OPS
			ei0 = il.Xor(8, operToIL_a(il, oper1, 8), il.Const(8, 1ULL << 63));
			ei0 = il.SetRegister(8, oper0->reg, ei0);
			il.AddInstruction(ei0);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_FNMADDx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FNMADD);
			break;

		case PPC_ID_FNMADDSx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FNMADDS);
			break;

		case PPC_ID_FNMSUBx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FNMSUB);
			break;

		case PPC_ID_FNMSUBSx:
			REQUIRE4OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FNMSUBS);
			break;

		case PPC_ID_FABSx:
			REQUIRE2OPS
			ei0 = il.And(8, operToIL_a(il, oper1, 8), il.Const(8, 0x7fffffffffffffffULL));
			ei1 = il.SetRegister(8, oper0->reg, ei0);
			il.AddInstruction(ei1);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_FNABSx:
			REQUIRE2OPS
			ei0 = il.Or(8, operToIL_a(il, oper1, 8), il.Const(8, 1ULL << 63));
			ei1 = il.SetRegister(8, oper0->reg, ei0);
			il.AddInstruction(ei1);
			if (instruction->flags.rc)
				RecordCR1(il);
			break;

		case PPC_ID_FRSQRTEx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRSQRTE);
			break;

		case PPC_ID_FRSQRTESx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRSQRTES);
			break;

		case PPC_ID_FRSPx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_ROUND_SINGLE);
			break;
		case PPC_ID_FREx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRE);
			break;
		case PPC_ID_FRESx:
			REQUIRE2OPS
			LiftScalarFP(il, instruction, PPC_INTRIN_FRES);
			break;

		case PPC_ID_CNTLZWx:
		case PPC_ID_CNTLZDx:
		case PPC_ID_CNTTZWx:
		case PPC_ID_CNTTZDx:
		{
			REQUIRE2OPS
			const bool word = instruction->id == PPC_ID_CNTLZWx || instruction->id == PPC_ID_CNTTZWx;
			const size_t size = word ? 4 : 8;
			const bool trailing = instruction->id == PPC_ID_CNTTZWx || instruction->id == PPC_ID_CNTTZDx;
			ei0 = trailing ? il.CountTrailingZeros(size, il.Register(size, oper1->reg))
				: il.CountLeadingZeros(size, il.Register(size, oper1->reg));
			if (size < addressSize_l)
				ei0 = il.ZeroExtend(addressSize_l, ei0);
			il.AddInstruction(il.SetRegister(addressSize_l, oper0->reg, ei0));
			if (instruction->flags.rc)
				RecordCR0(il, oper0->reg, addressSize_l);
			break;
		}

		case PPC_ID_PAIREDSINGLE_PSQ_ST:
			REQUIRE4OPS
		    // MYLOG("0x%08x psq_st args f%d r%d[%d] w:%lldd gcqr:%lld\n",
		    //   (uint32_t)addr, oper0->reg - PPC_REG_F0, oper1->mem.base - PPC_REG_R0, oper1->mem.disp, oper2->imm,
		    //   oper3->imm);
		    // MYLOG("opcount %d insn pnem %s\n", ppc->op_count, instruction->op_str);

			// w_l = oper2->imm;

			// The intrinsic used to perform the quantize operation.
			// optional, use output {} for empty.
			ei0 = SingleBits(il, il.Register(8, oper0->reg));
			ei0 = il.Intrinsic(
				{RegisterOrFlag::Register(LLIL_TEMP(3))},
				PPC_PS_INTRIN_QUANTIZE,
				{
					ei0,
					il.Const(4, oper3->uimm)
					}
				);

			il.AddInstruction(ei0);

			// Then store the quantized value
			ei0 = il.Store(4, operToIL(il, oper1, OTI_GPR0_ZERO, 0, addressSize_l),
		        // ei0
				il.Register(4, LLIL_TEMP(3))
				// ei2
			);
			il.AddInstruction(ei0);

			// we are supposed to quantize the upper 32 bits as well, ps1 if w=0
			// if (w_l == 0)
			// {

			// }
			break;

		case PPC_ID_PAIREDSINGLE_PSQ_L:
			REQUIRE4OPS
		    // w_l = oper2->imm;

		    ei0 = il.Load(4, operToIL(il, oper1, OTI_GPR0_ZERO, 0, addressSize_l)); // [d(rA)]
			ei0 = il.Intrinsic(
				{RegisterOrFlag::Register(LLIL_TEMP(3))},
				PPC_PS_INTRIN_DEQUANTIZE,
				{
					ei0,
					il.Register(8, oper0->reg),
					il.Const(4, oper3->uimm)
					}
				);

			il.AddInstruction(ei0);
			ei0 = DoubleBits(il, il.Register(4, LLIL_TEMP(3)));
			il.AddInstruction(il.SetRegister(8, oper0->reg, ei0));

			// again, if w=0 qdequantize ps1
			// if (w_l == 0)
			// {

			// }

			break;

		ReturnUnimpl:
		default:
			MYLOG("%s:%s() returning Unimplemented(...) on:\n",
			  __FILE__, __func__);

			// MYLOG("    %08llx: %02X %02X %02X %02X %s %s\n",
			//   addr, data[0], data[1], data[2], data[3],
			//   res->insn.mnemonic, res->insn.op_str);

			il.AddInstruction(il.Unimplemented());
	}

	return rc;
}
