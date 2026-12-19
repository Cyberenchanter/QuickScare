# Nearby Sharing Impersonation Client

> [!IMPORTANT]  
> This projected is forked from a [community Linux port](https://github.com/kidfromjupiter/nearby) of QuickShare. Special thanks to @kidfromjupiter, @proatgram and @vibhavp for Linux medium support.

## Runtime Dependencies

### Debian / Ubuntu

```sh
sudo apt update
sudo apt install libsdbus-c++-dev libsystemd-dev bluez libbluetooth-dev network-manager libnm-dev  libcurl4-openssl-dev
```

### Arch Linux

```sh
sudo pacman -S sdbus-cpp systemd bluez bluez-libs networkmanager libnm curl
```

After installing the packages, make sure the Bluetooth and NetworkManager
services are running:

```sh
sudo systemctl start bluetooth
sudo systemctl start NetworkManager
```

## Build Instructions
> [!IMPORTANT]  
> For your convenience, we provide prebuilt PoC binaries for AMD64 machines located at [binary_redis](../binary_redis/).

### Build Dependencies
Debian:
```sh
sudo apt install build-essential
```

Arch Linux:
```sh
sudo pacman -S base-devel
```

Install Bazelisk:
```sh
case "$(uname -m)" in 
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; false ;;
esac && \
sudo curl -fL -o /usr/local/bin/bazel \
  "https://github.com/bazelbuild/bazelisk/releases/download/v1.31.0/bazelisk-linux-${ARCH}" && \
sudo chmod +x /usr/local/bin/bazel
```
### Building PoCs
```sh
bazel build //sharing/linux/poc:sender
bazel build //sharing/linux/poc:receiver
```

Binaries can be located at ``bazel-bin/sharing/linux/poc/``.

## Usage
### Prepare the identity certificate
Follow instructions in [`identity_tool/`](../identity_tool/) to prepare a **cert.json** file whose keys have been synced to the victim device.
### Optional: changing Bluetooth MAC for Bluetooth adapter
For receiver impersonation to work properly, the Bluetooth MAC address in the certificate metadata section needs to match your hardware. Under most circumstances, this should be done by updating the cert.json file with the correct MAC address before syncing the certificate. However, we still provide instructions to change your hardware address for testing purposes. We used a CSR8510-A10 adapter, other adapters may have different instructions.

Download [bdaddr](https://github.com/thxomas/bdaddr).
```sh
sudo ./bdaddr -i hci<adapter id> AA:BB:CC:DD:EE:FF
```

### Sender Impersonation

```sh
/path/to/binary/sender [-c certificate_json] [-n spoofed_file_name] [-d spoofed_device_name] [path_to_payload]
```
All arguments except for the payload are optional. Default values are used for arguments not supplied by the user.

Wait for share targets to show up, and enter a digit to select a target to send.

### Receiver Impersonation

```sh
/path/to/binary/receiver [-c certificate_json] [-d spoofed_device_name]
```
All arguments are optional. Default values are used for arguments not supplied by the user.



