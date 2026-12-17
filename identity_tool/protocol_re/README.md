# Protocol Reverse Engineering

## Contents

- `proto/` — reversed protobufs for both device-to-device structures (e.g. ['wire_format.proto'](proto/wire_format.proto)) and web traffic structures (e.g. ['rpc_resources.proto'](proto/rpc_resources.proto)).
- `decrypt_MetadataFields.py` — decrypts the metadata field on captured certificates.
- `parse_listPublicCertificatesResponse.py` — parses the raw response for the listPublicCertificates web request.
- `parse_updateDeviceRequest.py` — parses the raw request for the updateDevice web request.
- `parse_listSenderCertificateResponse.py` — parses the raw response for the listSenderCertificate web request.
- `hook_pairedkeyverification.js` — debug logger on PairedKeyVerification protocol.
- `metadata_crypto.py` - shared crypto support.
- `gms.apk.jadx` — JADX project file for `base.apk` in the GMS bundle.

## Usage
If you need to regenerate the bindings after editing a `.proto` file:

```sh
python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto
```

To parse and decrypt a `ListPublicCertificates` response manually:

```sh
python parse_listPublicCertificatesResponse.py <hex_input_file>
python decrypt_MetadataFields.py <parsed_folder>
```

To parse an `UpdateDevice` request:

```sh
python parse_updateDeviceRequest.py <hex_input_file>
```