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

## Sender Impersonation PoC

```sh
bazel run //sharing/linux/poc:sender <path_to_payload>
```

## Receiver Impersonation PoC

```sh
bazel run //sharing/linux/poc:receiver
```
