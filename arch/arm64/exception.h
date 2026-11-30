#pragma once

#include "binaryninjaapi.h"

namespace Arm64Exception
{
	enum Kind : uint32_t { Svc = 1, Hvc = 2, Smc = 3, Breakpoint = 4 };

	inline void RegisterDefaults(BinaryNinja::Platform* platform)
	{
		for (auto [kind, name] : {std::pair{Svc, "svc"}, {Hvc, "hvc"}, {Smc, "smc"}, {Breakpoint, "brk"}})
			platform->SetExceptionDisplay({kind, UINT64_MAX, {.name = name, .valueMask = UINT64_MAX, .valueFromImmediate = true}});
		platform->SetExceptionModel({Svc, UINT64_MAX,
			{TrapExceptionModel, 0, ContinueAfterException}});
		platform->SetExceptionModel({Hvc, UINT64_MAX,
			{TrapExceptionModel, 0, ContinueAfterException}});
		platform->SetExceptionModel({Smc, UINT64_MAX,
			{TrapExceptionModel, 0, ContinueAfterException}});
		// Even immediate zero does not establish an ABI. Platforms must explicitly
		// select SMCCC (or a different convention) when the execution environment is known.
		platform->SetExceptionModel({Breakpoint, UINT64_MAX,
			{BreakpointExceptionModel, 0, TerminateAfterException}});
	}

	inline void RegisterSvc(BinaryNinja::Platform* platform)
	{
		platform->SetExceptionModel({Svc, UINT64_MAX,
			{SystemCallExceptionModel, 0, ContinueAfterException}});
		platform->SetExceptionDisplay({Svc, UINT64_MAX, {.name = "syscall", .valueMask = UINT64_MAX, .valueFromImmediate = true}, 0, UINT64_MAX});
	}
}
