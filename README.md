# Quick Scare

This repository contains tooling for our QuickShare (QS) impersonation attacks.

The toolkit is organized into three modules, each in its own directory:

- [`identity_tool/`](identity_tool/) — Frida-based tooling that captures and rewrites Quick Share's identity exchange traffic to the web API endpoints.

- [`qs_client/`](qs_client/) — A Linux-based Nearby Sharing client that implements our impersonation attacks.

- [`protocol_re/`](protocol_re/) — Python scripts that parse Quick Share Protocol Buffers messages.

## Dependencies

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../requirements.txt
```

## Usage
Please refer to the `README.md` in each directory for setup and usage instructions.

