# Identity Manipulation Module

Frida-based tooling that captures and rewrites Quick Share's identity exchange traffic to the web API endpoints.

## Contents

- `hook_listPublicCert.js` / `mitm_listPublicCert.py` — intercept and dump the `ListPublicCertificates`
  response.
- `hook_updateDevice.js` / `mitm_updateDevice.py` — intercept the `UpdateDevice` request and inject a
  forged QS identity as described in `cert.json`.
- `cert.json.example` — example for the forged identity.
- `protocol_re/` — Additional tools used during reverse engineering.

## Device Preparation

> [!IMPORTANT]  
> Our tools require a specific GMS version running on a rooted Android device. It is important to have the device ready before proceeding further.

A rooted arm64-v8a device running at least Android 15 and a throwaway Google account are required.

- Root the device using either [Magisk](https://topjohnwu.github.io/Magisk/install.html) or [KernelSU](https://kernelsu.org/guide/installation.html)
- Install the [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext/releases) module to your root manager.
- Install the [LSPosed](../binary_redis/LSPosed-v1.9.2-it-7399-release.zip) module to your root manager.
- Disconnect the device from the Internet.
- Install the [GMS build](../binary_redis/GMS.ver.26.02.35.(260400-862924022).apks.zip) and the [gmsUpdateBlocker](../binary_redis/gmsUpdateBlocker.apk).
- Open LSPosed manager from the system notifications, and enable the `com.cyberenchanter.appinstallblocker` module with default settings.
- Reboot the device, after which it's okay to connect the device to the Internet.
- Sign in with the throwaway Google account and enable QuickShare in `contacts` mode.
- Obtain a root shell (can be done by giving `com.android.shell` root access in the manager and invoke `su` in an ADB shell) and launch the frida server.

The frida server may crash due to GMS instability; running the following in an ADB shell can help:

```sh
setprop arm64.memtag.process.com.google.android.gms.persistent off
am force-stop com.google.android.gms
```

## Runtime Dependencies
- Install Python and Node first:

### MacOS

```sh
brew install python node
```

### Debian / Ubuntu

```sh
sudo apt update
sudo apt install python3 python3-pip python3-venv nodejs npm
```

### Arch Linux

```sh
sudo pacman -S python python-pip nodejs npm
```

- Then install these packages:
```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r ./requirements.txt
npm install frida-java-bridge --save
```

## Usage
### Extract identities via ListPublicCertificates

- Have another Google account add the attacker's account to their contacts, and enable QuickShare in `contacts` mode.  
- Connect the attacker Android device.
```sh
python mitm_listPublicCert.py [device_id]
```
The device_id is optional and should be used if you have multiple devices connected to your desktop. It can be obtained via `adb devices`.

- Open QuickShare, enter sender UI, and wait for the script output `[+] Capture processed successfully. ...`.
- The script saves the listPublicCert response as `Capture_publicCert_{datetime}`, then parses the certificates and decrypts the identities.

### Prepare the forged identity
- Make a copy of `cert.json.example` as `cert.json`.
- Update the metadata section using identities extracted from the previous step, or forge your own using public information from the Internet.

## Sync the forged identity via UpdateDevice
- Add the victim's email/phone number to the attacker's Google account contacts.
- Connect the attacker Android device.
```sh
python mitm_updateDevice.py [device_id]
```
The device_id is optional and should be used if you have multiple devices connected to your desktop. It can be obtained via `adb devices`.
- Open QuickShare, enter receiver UI, and wait for the script output `[+] Success. Original size: ...`.
- Enable airplane mode on the device, then disconnect.
