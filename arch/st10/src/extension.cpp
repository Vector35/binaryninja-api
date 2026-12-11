// Copyright (c) 2026 Vector 35 Inc
#include "extension.h"

#include <lowlevelilinstruction.h>
#include <algorithm>
#include <deque>

namespace C166 {
namespace BN = BinaryNinja;
namespace {
// These are function-local architectural latches, not process-global decoder
// state. Reserve them before the ordinary lifter allocates its temporaries.
constexpr uint32_t Value = LLIL_TEMP(0), Mode = LLIL_TEMP(1), Esfr = LLIL_TEMP(2);
constexpr uint32_t Count = LLIL_TEMP(3), Lock = LLIL_TEMP(4);
constexpr const char* OverrideKey = "c166.extensionOverrides";
thread_local const ExtensionFunctionContext* currentFunction = nullptr;
thread_local InstructionState currentState;

template <class T> struct ScopedValue {
  T& slot;
  T old;
  ScopedValue(T& slot, T value) : slot(slot), old(slot) { slot = value; }
  ~ScopedValue() { slot = old; }
};

uint8_t AddressMode(const InstructionState& state) { return state.ext_state & (ExtPage | ExtSegment); }

bool Join(std::vector<InstructionState>& states, InstructionState state) {
  for (auto& existing : states) {
    if (existing.ext_state != state.ext_state || existing.num_insns != state.num_insns) continue;
    uint32_t page = existing.pag10 == state.pag10 ? existing.pag10 : DynamicExtensionValue;
    uint32_t segment = existing.seg8 == state.seg8 ? existing.seg8 : DynamicExtensionValue;
    if (page == existing.pag10 && segment == existing.seg8) return false;
    existing.pag10 = page;
    existing.seg8 = segment;
    return true;
  }
  states.push_back(state);
  return true;
}

std::vector<InstructionState> Begin(const ExtensionPrefix& prefix, InstructionState incoming) {
  InstructionState state;
  state.ext_state = prefix.effects | ExtAtomic;
  state.num_insns = prefix.count;
  if (prefix.effects & ExtPage) state.pag10 = prefix.fromRegister ? DynamicExtensionValue : prefix.value;
  if (prefix.effects & ExtSegment) state.seg8 = prefix.fromRegister ? DynamicExtensionValue : prefix.value;
  std::vector<InstructionState> result{state};
  // The ISA specifies one reloaded counter, but not the fate of unrelated
  // overrides under a different nested prefix. Do not assume they are cleared
  // or preserved: retain both possibilities until the new range expires.
  if (incoming.num_insns) {
    if (!(prefix.effects & (ExtPage | ExtSegment)) && AddressMode(incoming)) {
      auto retained = state;
      retained.ext_state |= AddressMode(incoming);
      retained.pag10 = incoming.pag10;
      retained.seg8 = incoming.seg8;
      Join(result, retained);
    }
    if (!(prefix.effects & ExtRegister) && (incoming.ext_state & ExtRegister)) {
      auto copy = result;
      for (auto retained : copy) { retained.ext_state |= ExtRegister; Join(result, retained); }
    }
  }
  return result;
}

InstructionState Advance(InstructionState state) {
  if (!state.num_insns || --state.num_insns == 0) return {};
  return state;
}

std::vector<InstructionState> UnknownCallResult() {
  std::vector<InstructionState> result{{}};
  // An unanalyzed callee can consume the old range or start a new one. Neither
  // its latch value nor its return context may be borrowed from the caller.
  for (uint8_t count = 1; count <= 4; count++)
    for (uint8_t mode : {ExtNone, ExtPage, ExtSegment})
      for (uint8_t esfr : {ExtNone, ExtRegister}) {
        InstructionState state;
        state.ext_state = ExtAtomic | mode | esfr;
        state.num_insns = count;
        if (mode == ExtPage) state.pag10 = DynamicExtensionValue;
        if (mode == ExtSegment) state.seg8 = DynamicExtensionValue;
        result.push_back(state);
      }
  return result;
}

std::map<uint64_t, InstructionState> ReadOverrides(BN::BinaryView* view) {
  std::map<uint64_t, InstructionState> result;
  auto metadata = view->QueryMetadata(OverrideKey);
  if (!metadata || metadata->GetType() != ArrayDataType) return result;
  for (auto item : metadata->GetArray())
    if (item->GetType() != UnsignedIntegerDataType) return {};
  auto values = metadata->GetUnsignedIntegerList();
  if (values.empty() || values[0] != 1 || (values.size() - 1) % 4) return result;
  for (size_t i = 1; i < values.size(); i += 4) {
    if (values[i] >= 0x1000000 || (values[i + 1] & ~(ExtPage | ExtSegment | ExtRegister)) ||
        (values[i + 1] & (ExtPage | ExtSegment)) == (ExtPage | ExtSegment) || values[i + 2] != 1 ||
        values[i + 3] > ((values[i + 1] & ExtPage) ? 0x3ffu : 0xffu)) return {};
    InstructionState state;
    state.ext_state = values[i + 1];
    state.num_insns = 1;
    if (state.ext_state & ExtPage) state.pag10 = values[i + 3];
    if (state.ext_state & ExtSegment) state.seg8 = values[i + 3];
    result[values[i]] = state;
  }
  return result;
}

void WriteOverrides(BN::BinaryView* view, const std::map<uint64_t, InstructionState>& states) {
  std::vector<uint64_t> values{1};
  for (const auto& [address, state] : states) {
    values.insert(values.end(), {address, state.ext_state, 1,
        (state.ext_state & ExtPage) ? state.pag10 : state.seg8});
  }
  view->StoreMetadata(OverrideKey, new BN::Metadata(values));
}

void SetByte(BN::LowLevelILFunction& il, uint32_t reg, uint8_t value) {
  il.AddInstruction(il.SetRegister(1, reg, il.Const(1, value)));
}

void Clear(BN::LowLevelILFunction& il) {
  SetByte(il, Count, 0);
  SetByte(il, Mode, 0);
  SetByte(il, Esfr, 0);
  SetByte(il, Lock, 0);
}

void EmitAdvance(BN::LowLevelILFunction& il, const std::vector<InstructionState>& states) {
  bool sameCount = std::all_of(states.begin(), states.end(), [&](auto state) {
    return state.num_insns == states.front().num_insns;
  });
  if (sameCount) {
    if (states.front().num_insns == 1) Clear(il);
    else if (states.front().num_insns) SetByte(il, Count, states.front().num_insns - 1);
    return;
  }
  BN::LowLevelILLabel expire, decrement, done;
  il.AddInstruction(il.If(il.CompareUnsignedLessEqual(1, il.Register(1, Count), il.Const(1, 1)), expire, decrement));
  il.MarkLabel(expire);
  Clear(il);
  il.AddInstruction(il.Goto(done));
  il.MarkLabel(decrement);
  il.AddInstruction(il.SetRegister(1, Count, il.Sub(1, il.Register(1, Count), il.Const(1, 1))));
  il.MarkLabel(done);
}
}  // namespace

bool DecodeExtensionPrefix(const uint8_t* data, size_t length, ExtensionPrefix& prefix) {
  if (length < 2) return false;
  const uint8_t form = data[1] >> 6;
  prefix = {};
  prefix.count = ((data[1] >> 4) & 3) + 1;
  if (data[0] == 0xd1) {
    if ((data[1] & 0xf) || (form != 0 && form != 2)) return false;
    prefix.effects = form == 2 ? ExtRegister : ExtNone;
    prefix.length = 2;
    return true;
  }
  if (data[0] != 0xd7 && data[0] != 0xdc) return false;
  prefix.effects = ((form & 1) ? ExtPage : ExtSegment) | ((form & 2) ? ExtRegister : 0);
  prefix.length = data[0] == 0xd7 ? 4 : 2;
  prefix.fromRegister = data[0] == 0xdc;
  if (prefix.fromRegister) prefix.value = data[1] & 0xf;
  else {
    if (length < 4 || (data[1] & 0xf) || (data[3] & ((form & 1) ? 0xfc : 0xff))) return false;
    prefix.value = data[2] | (data[3] << 8);
  }
  return true;
}

void AnalyzeExtensions(BN::Function* function, ExtensionFunctionContext& context) {
  context = {};
  context.owner = function->GetObject();
  auto view = function->GetView();
  auto arch = function->GetArchitecture();
  context.manual = ReadOverrides(view);
  struct Node { std::vector<uint8_t> bytes; BN::InstructionInfo info; std::vector<uint64_t> successors; };
  std::map<uint64_t, Node> nodes;
  for (auto block : function->GetBasicBlocks()) {
    if (block->GetArchitecture() != arch) continue;
    for (uint64_t address = block->GetStart(); address < block->GetEnd();) {
      Node node;
      auto buffer = view->ReadBuffer(address, std::min<uint64_t>(4, block->GetEnd() - address));
      auto bytes = static_cast<const uint8_t*>(buffer.GetData());
      if (!arch->GetInstructionInfo(bytes, address, buffer.GetLength(), node.info) ||
          !node.info.length || node.info.length > buffer.GetLength()) break;
      node.bytes.assign(bytes, bytes + node.info.length);
      ExtensionPrefix prefix;
      context.hasExtensions |= DecodeExtensionPrefix(bytes, node.info.length, prefix);
      bool fallthrough = node.info.branchCount == 0;
      for (size_t i = 0; i < node.info.branchCount; i++) {
        auto type = node.info.branchType[i];
        if (type == CallDestination) fallthrough = true;
        else if (type == UnconditionalBranch || type == TrueBranch || type == FalseBranch)
          node.successors.push_back(node.info.branchTarget[i]);
      }
      // Known indirect destinations are recovered by the normal CFG analyzer.
      if (address + node.info.length == block->GetEnd())
        for (auto edge : block->GetOutgoingEdges())
          if (edge.target && edge.target->GetArchitecture() == arch) node.successors.push_back(edge.target->GetStart());
      if (fallthrough) node.successors.push_back(address + node.info.length);
      nodes[address] = std::move(node);
      address += nodes[address].info.length;
    }
  }
  for (auto it = context.manual.begin(); it != context.manual.end();) {
    if (!nodes.count(it->first)) it = context.manual.erase(it);
    else ++it;
  }
  context.hasExtensions |= !context.manual.empty();
  if (!context.hasExtensions) return;
  std::deque<uint64_t> pending;
  auto enqueue = [&](uint64_t address, InstructionState state) {
    if (nodes.count(address) && Join(context.states[address], state)) pending.push_back(address);
  };
  enqueue(function->GetStart(), {});
  while (!pending.empty()) {
    uint64_t address = pending.front(); pending.pop_front();
    auto& node = nodes.at(address);
    auto incoming = context.states[address];
    if (auto it = context.manual.find(address); it != context.manual.end()) incoming = {it->second};
    ExtensionPrefix prefix;
    for (auto state : incoming) {
      std::vector<InstructionState> outgoing;
      if (DecodeExtensionPrefix(node.bytes.data(), node.bytes.size(), prefix)) outgoing = Begin(prefix, state);
      else {
        bool live = state.num_insns > 1;
        state = Advance(state);
        outgoing.push_back(state);
        bool call = false;
        for (size_t i = 0; i < node.info.branchCount; i++) call |= node.info.branchType[i] == CallDestination;
        if (call && live) outgoing = UnknownCallResult();
      }
      for (auto next : node.successors) for (auto state : outgoing) enqueue(next, state);
    }
  }
}

InstructionState CurrentExtensionState() { return currentState; }
BN::ExprId ExtensionValue(BN::LowLevelILFunction& il, uint32_t value) {
  return value == DynamicExtensionValue ? il.Register(2, Value) : il.Const(2, value);
}

bool LiftExtensionPrefix(const uint8_t* data, size_t& length, BN::LowLevelILFunction& il) {
  ExtensionPrefix prefix;
  if (!DecodeExtensionPrefix(data, length, prefix)) return false;
  auto next = Begin(prefix, currentState);
  SetByte(il, Count, prefix.count);
  SetByte(il, Lock, 1);
  bool sameMode = std::all_of(next.begin(), next.end(), [&](auto state) { return AddressMode(state) == AddressMode(next[0]); });
  bool sameEsfr = std::all_of(next.begin(), next.end(), [&](auto state) { return (state.ext_state & ExtRegister) == (next[0].ext_state & ExtRegister); });
  il.AddInstruction(il.SetRegister(1, Mode, sameMode ? il.Const(1, AddressMode(next[0])) : il.Unimplemented()));
  il.AddInstruction(il.SetRegister(1, Esfr, sameEsfr ? il.Const(1, !!(next[0].ext_state & ExtRegister)) : il.Unimplemented()));
  if (prefix.effects & (ExtPage | ExtSegment)) {
    uint16_t mask = (prefix.effects & ExtPage) ? 0x3ff : 0xff;
    auto value = prefix.fromRegister ? il.And(2, il.Register(2, prefix.value), il.Const(2, mask)) : il.Const(2, prefix.value);
    il.AddInstruction(il.SetRegister(2, Value, value));
  }
  length = prefix.length;
  return true;
}

bool LiftWithExtensionContext(const uint8_t* data, uint64_t address, size_t& length,
    BN::LowLevelILFunction& il, const std::function<bool()>& lift) {
  std::vector<InstructionState> states{{}};
  auto owner = il.GetFunction();
  bool hasContext = currentFunction && owner && currentFunction->owner == owner->GetObject();
  if (hasContext) {
    if (auto it = currentFunction->states.find(address); it != currentFunction->states.end()) states = it->second;
    if (auto it = currentFunction->manual.find(address); it != currentFunction->manual.end()) states = {it->second};
  }
  ExtensionPrefix prefix;
  bool isPrefix = DecodeExtensionPrefix(data, length, prefix);
  std::vector<InstructionState> variants;
  for (auto state : states) {
    state.ext_state &= ExtRegister | ExtPage | ExtSegment;
    state.num_insns = isPrefix && state.ext_state ? 1 : 0;
    Join(variants, state);
  }
  // A join with distinct addressing contexts is a real runtime selection, not
  // permission to borrow the context of the first predecessor.
  BN::LowLevelILLabel done;
  size_t available = length;
  BN::InstructionInfo info;
  auto arch = il.GetArchitecture();
  if (hasContext && arch) arch->GetInstructionInfo(data, address, available, info);
  bool unknownAfterCall = false;
  for (size_t i = 0; i < info.branchCount; i++)
    if (info.branchType[i] == CallDestination)
      for (auto state : states) unknownAfterCall |= state.num_insns > 1;
  for (size_t i = 0; i < variants.size(); i++) {
    BN::LowLevelILLabel selected, other;
    if (i + 1 < variants.size()) {
      auto mode = il.CompareEqual(1, il.Register(1, Mode), il.Const(1, AddressMode(variants[i])));
      auto esfr = il.CompareEqual(1, il.Register(1, Esfr), il.Const(1, !!(variants[i].ext_state & ExtRegister)));
      il.AddInstruction(il.If(il.And(1, mode, esfr), selected, other));
      il.MarkLabel(selected);
    }
    ScopedValue scope(currentState, variants[i]);
    if (!isPrefix) EmitAdvance(il, states);
    if (unknownAfterCall) {
      il.AddInstruction(il.SetRegister(2, Value, il.Unimplemented()));
      for (auto reg : {Count, Mode, Esfr, Lock})
        il.AddInstruction(il.SetRegister(1, reg, il.Unimplemented()));
    }
    length = available;
    if (!lift()) return false;
    if (i + 1 < variants.size()) { il.AddInstruction(il.Goto(done)); il.MarkLabel(other); }
  }
  if (variants.size() > 1) il.MarkLabel(done);
  return true;
}

bool LiftExtensionFunction(BN::LowLevelILFunction* il, BN::FunctionLifterContext& context,
    ExtensionFunctionContext* extensions) {
  ScopedValue scope(currentFunction, static_cast<const ExtensionFunctionContext*>(extensions));
  if (extensions && extensions->hasExtensions) {
    il->SetCurrentAddress(context.GetPlatform()->GetArchitecture(), il->GetFunction()->GetStart());
    il->AddInstruction(il->SetRegister(2, Value, il->Const(2, 0)));
    Clear(*il);
  }
  return BN::Architecture::DefaultLiftFunction(il, context);
}

bool TextWithExtensionContext(uint64_t address, ExtensionFunctionContext* context,
    const std::function<bool()>& render) {
  InstructionState state;
  if (context) {
    if (auto it = context->states.find(address); it != context->states.end() && !it->second.empty()) {
      state = it->second.front();
      for (auto other : it->second) {
        if ((other.ext_state & 7) != (state.ext_state & 7)) return false;
        if (other.pag10 != state.pag10) state.pag10 = DynamicExtensionValue;
        if (other.seg8 != state.seg8) state.seg8 = DynamicExtensionValue;
      }
    }
    if (auto it = context->manual.find(address); it != context->manual.end()) state = it->second;
  }
  ScopedValue scope(currentState, state);
  return render();
}

void ApplyExtensionOverride(BN::BinaryView* view, uint64_t start, uint64_t length, uint8_t effects, uint32_t value) {
  auto states = ReadOverrides(view);
  auto arch = view->GetDefaultArchitecture();
  if (!arch || length > UINT64_MAX - start) return;
  for (uint64_t address = start; address < start + length;) {
    auto bytes = view->ReadBuffer(address, std::min<uint64_t>(4, start + length - address));
    BN::InstructionInfo info;
    if (!arch->GetInstructionInfo(static_cast<const uint8_t*>(bytes.GetData()), address, bytes.GetLength(), info) ||
        !info.length || info.length > bytes.GetLength()) return;
    InstructionState state;
    state.ext_state = effects;
    state.num_insns = 1;
    if (effects & ExtPage) state.pag10 = value;
    if (effects & ExtSegment) state.seg8 = value;
    states[address] = state;
    address += info.length;
  }
  WriteOverrides(view, states);
  view->Reanalyze();
}

void LoadLegacyExtensionOverrides(BN::BinaryView* view) {
  if (view->QueryMetadata("c166_state"))
    BN::LogWarn("Legacy C166 StateMap is unscoped. Reapply manual overrides to this target; automatic EXT state is recomputed.");
  view->Reanalyze();
}
}  // namespace C166
