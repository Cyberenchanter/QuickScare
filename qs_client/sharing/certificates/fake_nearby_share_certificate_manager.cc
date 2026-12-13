// Copyright 2022-2023 Google LLC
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

#include "sharing/certificates/fake_nearby_share_certificate_manager.h"

#include <stdint.h>

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "absl/log/log.h"
#include "absl/time/time.h"
#include "internal/base/file_path.h"
#include "internal/crypto_cros/ec_private_key.h"
#include "internal/crypto_cros/sha2.h"
#include "internal/crypto_cros/symmetric_key.h"
#include "nlohmann/json.hpp"
#include "sharing/certificates/constants.h"
#include "sharing/certificates/nearby_share_certificate_manager.h"
#include "sharing/certificates/nearby_share_encrypted_metadata_key.h"
#include "sharing/certificates/nearby_share_private_certificate.h"
#include "sharing/certificates/test_util.h"
#include "sharing/internal/public/context.h"
#include "sharing/local_device_data/nearby_share_local_device_data_manager.h"
#if defined(__linux__)
#include "sharing/linux/stubs/sharing_rpc_client.h"
#else
#include "location/nearby/sharing/lib/rpc/sharing_rpc_client.h"
#endif
#include "sharing/proto/enums.pb.h"
#include "sharing/proto/rpc_resources.pb.h"

namespace nearby {
namespace sharing {

using ::nearby::sharing::proto::DeviceVisibility;

namespace {

using Json = nlohmann::json;

// Parses comma-separated byte values such as "0x30, 0x81, 0x87". Decimal
// values are accepted as well, but every value must be in the range [0, 255].
bool ParseByteList(const Json& json, const char* field_name,
                   std::vector<uint8_t>* bytes) {
  if (!json.contains(field_name) || !json.at(field_name).is_string()) {
    return false;
  }

  const std::string encoded_bytes = json.at(field_name).get<std::string>();
  if (encoded_bytes.empty() || encoded_bytes.back() == ',') {
    return false;
  }

  std::vector<uint8_t> parsed_bytes;
  std::istringstream stream(encoded_bytes);
  std::string token;
  while (std::getline(stream, token, ',')) {
    token.erase(
        std::remove_if(token.begin(), token.end(), [](unsigned char character) {
          return std::isspace(character) != 0;
        }),
        token.end());
    if (token.empty()) {
      return false;
    }

    errno = 0;
    char* end = nullptr;
    const unsigned long value = std::strtoul(token.c_str(), &end, 0);
    if (errno != 0 || end != token.c_str() + token.size() || value > 0xff) {
      return false;
    }
    parsed_bytes.push_back(static_cast<uint8_t>(value));
  }

  if (parsed_bytes.empty()) {
    return false;
  }
  *bytes = std::move(parsed_bytes);
  return true;
}

}  // namespace

class NearbyShareClientFactory;

FakeNearbyShareCertificateManager::Factory::Factory() = default;

FakeNearbyShareCertificateManager::Factory::Factory(
    std::string certificate_json_path)
    : certificate_json_path_(std::move(certificate_json_path)) {}

FakeNearbyShareCertificateManager::Factory::~Factory() = default;

std::unique_ptr<NearbyShareCertificateManager>
FakeNearbyShareCertificateManager::Factory::CreateInstance(
    nearby::Context* context,
    NearbyShareLocalDeviceDataManager* local_device_data_manager,
   const FilePath& profile_path,
    nearby::sharing::api::IdentityRpcClient* identity_client) {
  auto instance = std::make_unique<FakeNearbyShareCertificateManager>(
      certificate_json_path_);
  instances_.push_back(instance.get());

  return instance;
}

FakeNearbyShareCertificateManager::GetDecryptedPublicCertificateCall::
    GetDecryptedPublicCertificateCall(
        NearbyShareEncryptedMetadataKey encrypted_metadata_key,
        CertDecryptedCallback callback)
    : encrypted_metadata_key(std::move(encrypted_metadata_key)),
      callback(std::move(callback)) {}

FakeNearbyShareCertificateManager::GetDecryptedPublicCertificateCall::
    GetDecryptedPublicCertificateCall(
        GetDecryptedPublicCertificateCall&& other) = default;

FakeNearbyShareCertificateManager::GetDecryptedPublicCertificateCall&
FakeNearbyShareCertificateManager::GetDecryptedPublicCertificateCall::operator=(
    GetDecryptedPublicCertificateCall&& other) = default;

FakeNearbyShareCertificateManager::GetDecryptedPublicCertificateCall::
    ~GetDecryptedPublicCertificateCall() = default;

FakeNearbyShareCertificateManager::FakeNearbyShareCertificateManager()
    : FakeNearbyShareCertificateManager(std::string()) {}

FakeNearbyShareCertificateManager::FakeNearbyShareCertificateManager(
    std::string certificate_json_path)
    : next_salt_(GetNearbyShareTestSalt()) {
  if (!certificate_json_path.empty()) {
    certificate_valid_ = LoadCertificateFromJson(certificate_json_path);
    return;
  }

  identity_key_ = {
      0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a,
      0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
      0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01,
      0x01, 0x04, 0x20, 0xff, 0x95, 0x3f, 0x98, 0x4e, 0x7d, 0xac, 0xea,
      0x2c, 0x5e, 0xf4, 0xa8, 0xb9, 0x47, 0x8c, 0xa0, 0xd8, 0xed, 0x0a,
      0xf0, 0x80, 0x5f, 0x1d, 0x35, 0x0f, 0x3e, 0x44, 0x9a, 0x9a, 0xc0,
      0x73, 0xe2, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x99, 0x57, 0x9a,
      0x86, 0x23, 0xb0, 0x4e, 0xa6, 0x26, 0x4a, 0xe2, 0x48, 0x67, 0x3d,
      0xdd, 0x1c, 0x17, 0xe1, 0x79, 0x0e, 0x26, 0xa9, 0x00, 0x59, 0x86,
      0xaf, 0x5e, 0x97, 0x18, 0xf0, 0x31, 0x77, 0x58, 0xab, 0x2c, 0xb9,
      0x38, 0x23, 0x77, 0x26, 0xf8, 0x03, 0x0d, 0x9e, 0x90, 0xb0, 0xfe,
      0x44, 0x52, 0x14, 0xcd, 0x86, 0x0b, 0xd1, 0xa5, 0x29, 0x10, 0x78,
      0x26, 0xe7, 0x57, 0x5b, 0xe9, 0xb1};
  secret_key_ = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
                 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
                 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
                 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf1};
  metadata_key_ = {0x5f, 0xc1, 0x59, 0xea, 0x65, 0x57, 0x89,
                   0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3};
  certificate_valid_ = true;
}

FakeNearbyShareCertificateManager::~FakeNearbyShareCertificateManager() =
    default;

bool FakeNearbyShareCertificateManager::LoadCertificateFromJson(
    const std::string& certificate_json_path) {
  std::ifstream input(certificate_json_path);
  if (!input.is_open()) {
    LOG(ERROR) << "Unable to open certificate JSON: " << certificate_json_path;
    return false;
  }

  try {
    const Json json = Json::parse(input);
    std::vector<uint8_t> identity_key;
    std::vector<uint8_t> secret_key;
    std::vector<uint8_t> metadata_key;
    if (!ParseByteList(json, "identity_key", &identity_key) ||
        !ParseByteList(json, "secret_key", &secret_key) ||
        !ParseByteList(json, "metadata_key", &metadata_key)) {
      LOG(ERROR) << "Invalid certificate JSON: identity_key, secret_key, and "
                    "metadata_key must be comma-separated byte strings.";
      return false;
    }

    const int64_t validity_hours = json.at("validity_hours").get<int64_t>();
    if (validity_hours <= 0) {
      LOG(ERROR) << "Invalid certificate JSON: validity_hours must be positive.";
      return false;
    }
    if (secret_key.size() != kNearbyShareNumBytesSecretKey ||
        metadata_key.size() != kNearbyShareNumBytesMetadataEncryptionKey) {
      LOG(ERROR) << "Invalid certificate JSON: secret_key must contain "
                 << kNearbyShareNumBytesSecretKey << " bytes and metadata_key "
                 << "must contain " << kNearbyShareNumBytesMetadataEncryptionKey
                 << " bytes.";
      return false;
    }

    identity_key_ = std::move(identity_key);
    secret_key_ = std::move(secret_key);
    metadata_key_ = std::move(metadata_key);
    validity_hours_ = validity_hours;
    LOG(INFO) << "Loaded certificate keys from " << certificate_json_path;
    return true;
  } catch (const Json::exception& error) {
    LOG(ERROR) << "Failed to parse certificate JSON " << certificate_json_path
               << ": " << error.what();
    return false;
  }
}

void FakeNearbyShareCertificateManager::GetDecryptedPublicCertificate(
    NearbyShareEncryptedMetadataKey encrypted_metadata_key,
    CertDecryptedCallback callback) {
    std::move(callback)(std::nullopt);
  // get_decrypted_public_certificate_calls_.emplace_back(encrypted_metadata_key,
  //                                                      std::move(callback));
}

void FakeNearbyShareCertificateManager::DownloadPublicCertificates() {
  ++num_download_public_certificates_calls_;
}

void FakeNearbyShareCertificateManager::ClearPublicCertificates(
    std::function<void(bool)> callback) {
  ++num_clear_public_certificates_calls_;
  callback(true);
}

std::optional<NearbySharePrivateCertificate>
FakeNearbyShareCertificateManager::GetValidPrivateCertificate(
    DeviceVisibility visibility) const {
  if (visibility == DeviceVisibility::DEVICE_VISIBILITY_EVERYONE ||
      visibility == DeviceVisibility::DEVICE_VISIBILITY_HIDDEN) {
    return std::nullopt;
  }
  if (!certificate_valid_) {
    return std::nullopt;
  }

  auto not_before = absl::Now();
  auto not_after = not_before + absl::Hours(validity_hours_);
  auto identity_key_pair =
      crypto::ECPrivateKey::CreateFromPrivateKeyInfo(identity_key_);
  if (identity_key_pair == nullptr) {
    LOG(ERROR) << "Failed to import the certificate identity key.";
    return std::nullopt;
  }

  auto secret_key = crypto::SymmetricKey::Import(
      crypto::SymmetricKey::Algorithm::AES,
      std::string(reinterpret_cast<const char*>(secret_key_.data()),
                  secret_key_.size()));
  if (secret_key == nullptr) {
    LOG(ERROR) << "Failed to import the certificate secret key.";
    return std::nullopt;
  }

  std::vector<uint8_t> id(kNearbyShareNumBytesCertificateId);
  crypto::SHA256HashString(secret_key->key(), id.data(), id.size());
  auto metadata_key = metadata_key_;

  // These fields do not matter, as the victim gets the certificate forged by
  // the identity tool instead.
  constexpr uint8_t baddr[] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  proto::EncryptedMetadata metadata([baddr] {
    nearby::sharing::proto::EncryptedMetadata metadata;
    metadata.set_device_name("Device");
    metadata.set_full_name("Name");
    metadata.set_icon_url("https://lh3.googleusercontent.com/a/");
    metadata.set_account_name("test@test.com");
    metadata.set_vendor_id(0);
    metadata.set_bluetooth_mac_address(baddr, 6u);
    return metadata;
  }());
  NearbySharePrivateCertificate cert(
      visibility, not_before, not_after, std::move(identity_key_pair),
      std::move(secret_key), metadata_key, id, metadata,
      std::set<std::vector<uint8_t>>());
  cert.next_salts_for_testing() = std::queue<std::vector<uint8_t>>();
  cert.next_salts_for_testing().push(next_salt_);
  return cert;
}

void FakeNearbyShareCertificateManager::UpdatePrivateCertificateInStorage(
    const NearbySharePrivateCertificate& private_certificate) {}

}  // namespace sharing
}  // namespace nearby
