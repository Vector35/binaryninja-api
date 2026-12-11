// Copyright (c) 2026. Battelle Energy Alliance, LLC
// ALL RIGHTS RESERVED

#include "device.h"

#include <algorithm>
#include <cctype>
#include <string>

#include "util.h"

namespace C166 {
namespace BN = BinaryNinja;

bool IsC166View(BN::BinaryView* view) {
  auto arch = view->GetDefaultArchitecture();
  if (!arch) return false;
  const auto name = arch->GetName();
  return name == "c166tc" || name == "c166tvx" || name == "c166v2";
}

void ApplyXC16xPeripheralDefinitions(BN::BinaryView* view) {
  if (!IsC166View(view)) return;
  BN::TypeBuilder word(BN::Type::IntegerType(2, false));
  word.SetVolatile(true);
  auto type = word.Finalize();
  auto define = [&](uint64_t address, const std::string& name) {
    BN::DataVariable existing;
    if (view->GetDataVariableAtAddress(address, existing)) {
      // Do not overwrite user types, or split an existing containing object.
      if (!existing.autoDiscovered || existing.address != address) return;
    }
    view->DefineDataVariable(address, type);
    if (view->GetSymbols(address, 1).empty())
      view->DefineAutoSymbol(new BN::Symbol(DataSymbol, name, address));
  };

  // The existing named SFR table describes the XC16x peripheral map. Its
  // peripheral IDs are physical addresses; mapped CPU-register IDs are excluded.
  // Selecting this profile is explicit: these names are not universal C166 SFRs.
  for (const auto reg : Instruction::GetSfrRegisters()) {
    if (Instruction::IsILRegister(reg)) continue;
    std::string name = Instruction::RegToStr(reg);
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    define(reg, name);
  }
  // XC16x IIC registers occupy the memory-mapped peripheral area, not SFRs.
  define(0xE600, "IIC_CFG");
  define(0xE602, "IIC_CON");
  define(0xE604, "IIC_ST");
  define(0xE606, "IIC_ADR");
  define(0xE608, "IIC_RTBL");
  define(0xF1E0, "RSTCON");
  view->Reanalyze();
}
}
