// Copyright 2026 Cyberenchanter
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "sharing/flags/nearby_sharing_flags.h"

#include <atomic>

namespace nearby::sharing::myflags {
namespace {

std::atomic<bool> g_disable_bluetooth_medium{false};

}  // namespace

bool IsBluetoothMediumDisabled() {
  return g_disable_bluetooth_medium.load(std::memory_order_relaxed);
}

void SetBluetoothMediumDisabled(bool disabled) {
  g_disable_bluetooth_medium.store(disabled, std::memory_order_relaxed);
}

}  // namespace nearby::sharing::myflags
