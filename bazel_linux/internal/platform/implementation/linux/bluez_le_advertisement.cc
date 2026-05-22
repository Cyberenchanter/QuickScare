// Copyright 2023 Google LLC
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

#include <vector>

#include "internal/platform/implementation/ble.h"
#include "internal/platform/implementation/linux/bluez.h"
#include "internal/platform/implementation/linux/bluez_le_advertisement.h"
#include "internal/platform/logging.h"
#include "internal/platform/uuid.h"

namespace nearby {
namespace linux {
namespace bluez {
  std::string BytesToHexString(const std::vector<uint8_t>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) {
      oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
  }
LEAdvertisement::LEAdvertisement(
    sdbus::IConnection& system_bus, sdbus::ObjectPath path,
    const api::ble::BleAdvertisementData& advertising_data,
    api::ble::AdvertiseParameters advertise_set_parameters)
    : AdaptorInterfaces(system_bus, std::move(path)),
      is_extended_advertisement_(advertising_data.is_extended_advertisement),
      advertise_set_parameters_(advertise_set_parameters) {
  for (const auto& [uuid, data] : advertising_data.service_data) {
    std::vector<uint8_t> data_bytes(data.size());
    const auto* bytes = data.data();

    // Use the 16-bit UUID string (e.g. "FEF3") as the ServiceData key when
    // the UUID is a standard Bluetooth Base UUID.  BlueZ's bt_string_to_uuid()
    // dispatches on string length: a 4-char key is parsed as UUID16 and
    // encoded with AD type 0x16 (2-byte UUID), while the full 36-char
    // canonical form is parsed as UUID128 / AD type 0x21 (16-byte UUID).
    //
    // On BLE 4.0 adapters (e.g. CSR8510 A10) the legacy advertising PDU is
    // only 31 bytes.  With a 128-bit key the Service Data AD structure alone
    // is 1+1+16+data_len bytes — for 27 bytes of payload that's 45, which
    // can't fit in either the ADV PDU or the Scan Response PDU, and the
    // kernel rejects it ("Advertising data too long").
    //
    // With a 16-bit key the AD structure is 1+1+2+data_len = 31 bytes for
    // 27 bytes of payload, fitting exactly in the Scan Response PDU while
    // BlueZ places the 3-byte Flags in the ADV PDU.
    std::string uuid_key;
    if (uuid.GetBtUuid16().has_value()) {
      uuid_key = uuid.Get16BitAsString();
    } else {
      uuid_key = std::string(uuid);
    }

    // NOTE: We intentionally do NOT add the UUID to service_uuids_.
    // The UUID is already embedded inside the Service Data AD structure
    // (AD type 0x16), so including it separately in the Complete List of
    // 16-bit Service UUIDs (AD type 0x03) is redundant and wastes bytes.
    // Scanning still works because AdvertisementMonitor patterns match on
    // AD type 0x16.

    for (size_t i = 0; i < data.size(); i++) {
      data_bytes[i] = bytes[i];
    }
    LOG(INFO) << __func__ << ": service_uuid=" << std::string(uuid)
              << " service_data_key=" << uuid_key
              << " service_data_size=" << data_bytes.size()
              << " service_data=" << BytesToHexString(data_bytes)
              << " is_extended=" << is_extended_advertisement_;

    // BlueZ places "ServiceData" in client->data (the ADV PDU) and
    // "ScanResponseServiceData" in client->scan (the Scan Response PDU).
    //
    // For legacy (non-extended) advertisements on BLE 4.x adapters the ADV
    // PDU has only ~28 usable bytes (31 minus 3 for kernel-managed Flags
    // when the adapter is discoverable).  A 16-bit-UUID service data AD
    // structure with 27 bytes of payload is 31 bytes — too large for the
    // ADV PDU, but fits exactly in the Scan Response PDU (31 bytes max).
    //
    // Extended advertisements don't have this limitation, so they can keep
    // the data in the primary ADV PDU.
    if (is_extended_advertisement_) {
      service_data_.insert(
          {uuid_key, sdbus::Variant(data_bytes)});
    } else {
      scan_response_service_data_.insert(
          {uuid_key, sdbus::Variant(data_bytes)});
    }
  }

  registerAdaptor();

  LOG(INFO) << __func__
                       << ": Created a org.bluez.LEAdvertisement1 instance at "
                       << getObject().getObjectPath();
}
}  // namespace bluez
}  // namespace linux
}  // namespace nearby
