# Identity Manipulation Module

Frida-based tooling that captures and rewrites Quick Share's identity exchange traffic to the web API endpoints.

## Contents

- `hook_listPublicCert.js` / `mitm_listPublicCert.py` — intercept and dump the `ListPublicCertificates`
  response.
- `hook_updateDevice.js` / `mitm_updateDevice.py` — intercept the `UpdateDevice` request and inject a
  forged QS identity before it is uploaded.
- `cert_config.json` — configuration for the forged identity.
- `GMS(...).apks.zip` — the GMS binary hook target.

## Dependencies

```sh
npm install frida-java-bridge --save
```


## Device preparation

A rooted arm64-v8a device running at least Android 15 and a throwaway Google account are required.

- Install the GMS build `260235` included in this directory.
- Obtain a root shell and launch the frida server.

The frida server may crash due to GMS instability; running the following in an ADB shell can help:

```sh
setprop arm64.memtag.process.com.google.android.gms.persistent off
am force-stop com.google.android.gms
```

## Extract identities via ListPublicCertificates

- Connect your device.

```sh
python mitm_listPublicCert.py [device_id]
```

- Open QuickShare, enter sender mode, and wait for the script output.
- The script saves the listPublicCert response as `dump.hex` in a new directory, then parses the certificates and decrypts the identities.

## Inject forged certificates via UpdateDevice

- Define the forged certificate in `cert.json`, then connect your device.

```sh
python mitm_updateDevice.py
```

- Open QuickShare, enter receiver mode, and wait for the script output.
- Enable airplane mode on the device, then disconnect.
