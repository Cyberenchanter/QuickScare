# Quick Scare

This repository contains tooling for our QuickShare (QS) impersonation attacks.

The toolkit is organized into three modules, each in its own directory:

- [`identity_tool/`](identity_tool/) — Frida-based tooling that captures and rewrites Quick Share's identity exchange web traffic for the first stage of our attacks.

- [`protocol_re/`](identity_tool/protocol_re/) — Scripts used during reverse engineering.

- [`qs_client/`](qs_client/) — A Linux-based Nearby Sharing client that implements the rest of stages of our impersonation attacks.

## Dependencies and Usage
Please refer to the `README.md` in each directory for setup and usage instructions.

The general idea is to use [`identity_tool/`](identity_tool/) first to prepare an identity to spoof as and sync it remotely to the victim device, then use the PoCs in [`qs_client/`](qs_client/) to test sender/receiver impersonation attacks.
