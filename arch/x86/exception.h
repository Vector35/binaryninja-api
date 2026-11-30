#pragma once

#include "binaryninjaapi.h"

namespace X86Exception
{
	constexpr uint64_t Hlt = 0xf4;

	inline void SetHltModel(BinaryNinja::Platform* platform, BNExceptionContinuation continuation)
	{
		platform->SetExceptionModel({Hlt, UINT64_MAX, {TrapExceptionModel, 0, continuation}});
	}
}
