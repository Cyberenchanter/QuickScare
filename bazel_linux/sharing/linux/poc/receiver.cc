// Auto-accept Nearby Share receiver PoC.

#include "sharing/linux/nearby_sharing_api.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>

#include "sharing/proto/enums.pb.h"

using nearby::sharing::NearbySharingApi;

static std::atomic<bool> g_running{true};

static void OnSignal(int /*signum*/) {
  g_running.store(false, std::memory_order_relaxed);
}

static std::string DeviceTypeString(int device_type) {
  switch (device_type) {
    case 0:
      return "Unknown";
    case 1:
      return "Phone";
    case 2:
      return "Tablet";
    case 3:
      return "Laptop";
    default:
      return "Device";
  }
}

static bool IsTerminalTransferStatus(
    NearbySharingApi::TransferStatus status) {
  return status == NearbySharingApi::TransferStatus::kFailed ||
         status == NearbySharingApi::TransferStatus::kCancelled ||
         status == NearbySharingApi::TransferStatus::kRejected ||
         status == NearbySharingApi::TransferStatus::kTimedOut;
}

int main(int argc, char* argv[]) {
  if (argc > 1) {
    std::cerr << "Usage: " << argv[0] << "\n";
    return 1;
  }

  NearbySharingApi api;
  NearbySharingApi::Listener listener;

  listener.target_discovered_cb =
      [](const NearbySharingApi::ShareTargetInfo& info) {
        std::cout << "[poc] + Discovered " << info.device_name << " ("
                  << DeviceTypeString(info.device_type) << ", id=" << info.id
                  << ")\n";
      };

  listener.target_lost_cb = [](int64_t id) {
    std::cout << "[poc] - Lost id=" << id << "\n";
  };

  listener.transfer_update_cb =
      [&api](const NearbySharingApi::TransferUpdateInfo& update) {
        std::cout << "[poc] Transfer "
                  << NearbySharingApi::TransferStatusToString(update.status)
                  << " (" << static_cast<int>(update.progress * 100) << "%)\n";

        if (update.status ==
            NearbySharingApi::TransferStatus::kAwaitingLocalConfirmation) {
          api.Accept(update.share_target_id,
                     [](NearbySharingApi::StatusCode code) {
                       if (code != NearbySharingApi::StatusCode::kOk) {
                         std::cerr << "[poc] Accept failed: "
                                   << NearbySharingApi::StatusCodeToString(code)
                                   << "\n";
                       }
                     });
          return;
        }

        if (update.status == NearbySharingApi::TransferStatus::kComplete) {
          if (!update.first_file_name.empty()) {
            std::cout << "[poc] Saved: " << update.first_file_name;
            if (!update.first_file_path.empty()) {
              std::cout << " -> " << update.first_file_path;
            }
            std::cout << "\n";
          }
          for (const auto& text : update.text_attachments) {
            std::cout << "[poc] Text: " << text.text_body << "\n";
          }
          return;
        }

        if (IsTerminalTransferStatus(update.status)) {
          std::cout << "[poc] Transfer ended.\n";
        }
      };

  api.SetListener(std::move(listener));

  api.StartReceiveMode(
      nearby::sharing::proto::DEVICE_VISIBILITY_ALL_CONTACTS,
      [](NearbySharingApi::StatusCode code) {
        if (code != NearbySharingApi::StatusCode::kOk) {
          std::cerr << "[poc] Start failed: "
                    << NearbySharingApi::StatusCodeToString(code) << "\n";
          g_running.store(false, std::memory_order_relaxed);
          return;
        }
        std::cout << "[poc] Listening...\n";
      });

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);

  while (g_running.load(std::memory_order_relaxed)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
  }

  std::cout << "\n[poc] Shutting down...\n";

  api.StopReceiveMode([](NearbySharingApi::StatusCode code) {
    std::cout << "[poc] Stop: " << NearbySharingApi::StatusCodeToString(code)
              << "\n";
  });

  api.Shutdown([](NearbySharingApi::StatusCode code) {
    std::cout << "[poc] Shutdown: "
              << NearbySharingApi::StatusCodeToString(code) << "\n";
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(500));

  return 0;
}
