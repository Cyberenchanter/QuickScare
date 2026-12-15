# Protocol Analysis Module

Python scripts that parse Quick Share (QS) Protocol Buffers messages into a human-readable format and
implement the cryptographic operations related to QS identities. It covers both device-to-device
structures (e.g. ['wire_format.proto'](proto/wire_format.proto)) and web traffic structures
(e.g. ['rpc_resources.proto'](proto/rpc_resources.proto)).

If you need to regenerate the bindings after editing a `.proto` file:

```sh
python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto
```

## Usage

Parse and decrypt a `ListPublicCertificates` response captured with the
[`identity_tool`](../identity_tool/) module:

```sh
python parse_listPublicCertificatesResponse.py <hex_input_file>
python decrypt_MetadataFields.py <parsed_folder>
```

Parse an `UpdateDevice` request:

```sh
python parse_updateDeviceRequest.py <hex_input_file>
```