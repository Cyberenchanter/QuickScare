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

#include <functional>
#include <memory>
#include <optional>
#include <queue>
#include <utility>
#include <vector>

#include "absl/log/log.h"
#include "absl/log/check.h"
#include "internal/base/file_path.h"
#include "internal/crypto_cros/sha2.h"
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

class NearbyShareClientFactory;

FakeNearbyShareCertificateManager::Factory::Factory() = default;

FakeNearbyShareCertificateManager::Factory::~Factory() = default;

std::unique_ptr<NearbyShareCertificateManager>
FakeNearbyShareCertificateManager::Factory::CreateInstance(
    nearby::Context* context,
    NearbyShareLocalDeviceDataManager* local_device_data_manager,
   const FilePath& profile_path,
    nearby::sharing::api::IdentityRpcClient* identity_client) {
  auto instance = std::make_unique<FakeNearbyShareCertificateManager>();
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
    : next_salt_(GetNearbyShareTestSalt()) {}

FakeNearbyShareCertificateManager::~FakeNearbyShareCertificateManager() =
    default;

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
  //auto cert = GetNearbyShareTestPrivateCertificate(visibility);

    auto not_before = absl::Now();
    constexpr absl::Duration kNearbyShareCertificateValidityPeriod = absl::Hours(72);
    auto not_after = not_before + kNearbyShareCertificateValidityPeriod;
    // Important: keep these keys in sync with the ones used in the identity tool.
    constexpr uint8_t ec_keypair[] = {0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xff, 0x95, 0x3f, 0x98, 0x4e, 0x7d, 0xac, 0xea, 0x2c, 0x5e, 0xf4, 0xa8, 0xb9, 0x47, 0x8c, 0xa0, 0xd8, 0xed, 0x0a, 0xf0, 0x80, 0x5f, 0x1d, 0x35, 0x0f, 0x3e, 0x44, 0x9a, 0x9a, 0xc0, 0x73, 0xe2, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x99, 0x57, 0x9a, 0x86, 0x23, 0xb0, 0x4e, 0xa6, 0x26, 0x4a, 0xe2, 0x48, 0x67, 0x3d, 0xdd, 0x1c, 0x17, 0xe1, 0x79, 0x0e, 0x26, 0xa9, 0x00, 0x59, 0x86, 0xaf, 0x5e, 0x97, 0x18, 0xf0, 0x31, 0x77, 0x58, 0xab, 0x2c, 0xb9, 0x38, 0x23, 0x77, 0x26, 0xf8, 0x03, 0x0d, 0x9e, 0x90, 0xb0, 0xfe, 0x44, 0x52, 0x14, 0xcd, 0x86, 0x0b, 0xd1, 0xa5, 0x29, 0x10, 0x78, 0x26, 0xe7, 0x57, 0x5b, 0xe9, 0xb1};
    constexpr uint8_t sec_key[] = { 0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
    0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
    0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf1};
    constexpr uint8_t metakey[] = {0x5f, 0xc1, 0x59, 0xea, 0x65,
                                          0x57, 0x89, 0xa5, 0xb7, 0xa7,
                                          0xf5, 0x04, 0xbb, 0xf3};
    auto identity_key_pair = crypto::ECPrivateKey::CreateFromPrivateKeyInfo(ec_keypair);
    DCHECK(identity_key_pair != nullptr);

    auto secret_key = crypto::SymmetricKey::Import(crypto::SymmetricKey::Algorithm::AES,
      std::string(reinterpret_cast<const char*>(sec_key), 32));
    DCHECK(secret_key != nullptr);
    std::vector<uint8_t> id(32);
    crypto::SHA256HashString(secret_key->key(), id.data(), id.size());

    auto metadata_key = std::vector<uint8_t>(metakey, metakey + sizeof(metakey));

    // These fields do not matter, as the victim gets the certificate forged by the identity tool instead. 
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
  NearbySharePrivateCertificate cert = NearbySharePrivateCertificate(visibility, not_before, not_after,
      std::move(identity_key_pair), std::move(secret_key), metadata_key, id, metadata, std::set<std::vector<uint8_t>>());
  cert.next_salts_for_testing() = std::queue<std::vector<uint8_t>>();
  cert.next_salts_for_testing().push(next_salt_);
  return cert;
}

void FakeNearbyShareCertificateManager::UpdatePrivateCertificateInStorage(
    const NearbySharePrivateCertificate& private_certificate) {}

}  // namespace sharing
}  // namespace nearby
