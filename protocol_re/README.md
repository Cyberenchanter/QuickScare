# QuickShare Python Tools

This folder contains scripts designed to analyze and modify QSCertificate exchange with Google.

## Dependencies

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If frida hooks are broken
```sh
rm -rf node_modules
rm package.json
rm package-lock.json
npm install frida-java-bridge --save
```

## Device preperation
A rooted arm64v8 device running at least Android 15 is required.

- Install the GMS build 260235035 included with this release.
- Obtain a root shell and launch frida server

Note that frida server may crash due to GMS instability, running the following command in a ADB shell might help.
```sh
setprop arm64.memtag.process.com.google.android.gms.persistent off
am force-stop com.google.android.gms
```

## Intercept listPublicCertificate
- Connect your device
```sh
python mitm_listPublicCert.py <hex_output>
```
- Open QuickShare, enter sender mode and wait for script output.
```sh
python parse_listPublicCertificatesResponse.py <hex_input>
python decrypt_MetadataFields.py <parsed_folder>
```

## Inject new certs via UpdateDevice
- Customize the certificate payload in mitm_updateDevice.py
- Connect your device
```sh
python mitm_updateDevice.py
```
- Open QuickShare, enter receiver mode and wait for script output.
- Enable airplane mode on the device, then disconnect.