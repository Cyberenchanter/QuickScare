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

struct Options {
  std::string device_name;
  std::string certificate_json_path;
  bool has_device_name_override = false;
};


static void PrintUsage(const char* program) {
  std::cerr << "Usage: " << program
            << " [-c certificate_json] [-d spoofed_device_name]\n";
}

static bool ParseArgs(int argc, char* argv[], Options* options) {
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];

    if (arg == "-h" || arg == "--help") {
      PrintUsage(argv[0]);
      return false;
    }

    if (arg == "-d") {
      if (++i >= argc) {
        std::cerr << "Missing value for -d\n";
        PrintUsage(argv[0]);
        return false;
      }
      options->device_name = argv[i];
      options->has_device_name_override = true;
      continue;
    }

    if (arg == "-c") {
      if (++i >= argc) {
        std::cerr << "Missing value for -c\n";
        PrintUsage(argv[0]);
        return false;
      }
      options->certificate_json_path = argv[i];
      if (options->certificate_json_path.empty()) {
        std::cerr << "Certificate JSON path cannot be empty\n";
        return false;
      }
      continue;
    }

    if (!arg.empty() && arg[0] == '-') {
      std::cerr << "Unknown option: " << arg << "\n";
      PrintUsage(argv[0]);
      return false;
    }

    if (!arg.empty()) {
      std::cerr << "Unexpected argument: " << arg << "\n";
      PrintUsage(argv[0]);
      return false;
    }
  }

  return true;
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

static NearbySharingApi CreateApi(const Options& options) {
  if (options.has_device_name_override ||
      !options.certificate_json_path.empty()) {
    return NearbySharingApi(options.device_name,
                            options.certificate_json_path);
  }
  return NearbySharingApi();
}

static bool ResolveInputPath(const std::string& path, std::string* resolved) {
  std::error_code error;
  std::filesystem::path input_path(path);
  std::filesystem::path resolved_path;

  if (input_path.is_absolute()) {
    resolved_path = input_path;
  } else if (const char* working_directory =
                 std::getenv("BUILD_WORKING_DIRECTORY")) {
    resolved_path = std::filesystem::path(working_directory) / input_path;
  } else {
    resolved_path = std::filesystem::absolute(input_path, error);
  }

  if (error) {
    std::cerr << "[poc] Failed to resolve input path: " << error.message()
              << "\n";
    return false;
  }

  *resolved = resolved_path.lexically_normal().string();
  return true;
}

int main(int argc, char* argv[]) {
  Options options;
  if (!ParseArgs(argc, argv, &options)) {
    return 1;
  }
  if (!options.certificate_json_path.empty() &&
      !ResolveInputPath(options.certificate_json_path,
                        &options.certificate_json_path)) {
    return 1;
  }

  std::cout << "[poc] Receiver Impersonation" << "\n"
            << "[poc] Device name: "
            << (options.has_device_name_override ? options.device_name
                                                 : "<certificate default>")
            << "\n"
            << "[poc] Certificate JSON: "
            << (options.certificate_json_path.empty()
                    ? "<built-in default>"
                    : options.certificate_json_path)
            << "\n\n";

  NearbySharingApi api = CreateApi(options);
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
