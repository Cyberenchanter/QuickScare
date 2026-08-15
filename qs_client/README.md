# Nearby Sharing Impersonation Client

> [!IMPORTANT]  
> This projected is forked from a [community Linux port](https://github.com/kidfromjupiter/nearby) of QuickShare. Special thanks to @kidfromjupiter, @proatgram and @vibhavp for Linux medium support.

## Linux Dependencies

### Debian / Ubuntu

```sh
sudo apt update
sudo apt install libsdbus-c++-dev libsystemd-dev bluez libbluetooth-dev network-manager libnm-dev
```

### Fedora

```sh
sudo dnf install sdbus-cpp-devel systemd-devel bluez bluez-libs-devel NetworkManager NetworkManager-libnm-devel
```

### Arch Linux

```sh
sudo pacman -S sdbus-cpp systemd bluez bluez-libs networkmanager
```

After installing the packages, make sure the Bluetooth and NetworkManager
services are running:

```sh
sudo systemctl enable --now bluetooth
sudo systemctl enable --now NetworkManager
```

## Changing Bluetooth MAC for Bluetooth adapter
We used a CSR8510-A10 adapter, other adapters may have different instructions.

Download ['bdaddr'](https://github.com/thxomas/bdaddr).
```sh
sudo ./bdaddr -i hci<adapter id> AA:BB:CC:DD:EE:FF
```
## Forging new identity
Please refer to the [`identity_tool/`](../identity_tool/), and make sure the [`certificate manager`](sharing/certificates/fake_nearby_share_certificate_manager.cc) use the same keys.


## Sender Impersonation PoC

```sh
bazel run //sharing/linux/poc:sender <path_to_payload>
```
Wait for share targets to show up, and enter a digit to select a target to send.

## Receiver Impersonation PoC

```sh
bazel run //sharing/linux/poc:receiver
```
