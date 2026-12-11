#ifndef SRC_DEVICE_H_
#define SRC_DEVICE_H_

#include <binaryninjaapi.h>

namespace C166 {
bool IsC166View(BinaryNinja::BinaryView* view);
void ApplyXC16xPeripheralDefinitions(BinaryNinja::BinaryView* view);
}

#endif
