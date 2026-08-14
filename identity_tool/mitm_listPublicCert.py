import sys
import argparse
import os


def build_message_handler(output_file):
    def on_message(message, data):
        if message["type"] == "send":
            payload = message.get("payload", {})

            if isinstance(payload, dict) and payload.get("action") == "dump_certs":
                if data is None:
                    print("[-] Received dump_certs message but binary data is None.")
                    return

                hex_str = data.hex()
                output_dir = os.path.dirname(output_file)
                if output_dir:
                    os.makedirs(output_dir, exist_ok=True)

                with open(output_file, "w") as f:
                    f.write(hex_str)

                print(f"[+] Wrote {len(data)} bytes ({len(hex_str)} hex chars) to {output_file}")

        elif message["type"] == "error":
            print(f"[!] Script error: {message['stack']}")

        else:
            print(f"[js] {message}")

    return on_message


def main(target_app, output_file, device_id=None):
    global script
    import frida
    
    print(f"[*] Attaching to {target_app}...")
    print(f"[*] Output file: {output_file}")
    if device_id:
        print(f"[*] Using device ID: {device_id}")
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device()
    try:
        session = device.attach(target_app)
    except Exception as e:
        print(f"[-] Failed to attach: {e}")
        sys.exit(1)

    print("[*] Compiling Frida script with bridges...")
    compiler = frida.Compiler()
    
    def on_diagnostics(diag):
        print(f"[Compiler] {diag}")
        
    compiler.on("diagnostics", on_diagnostics)
    
    bundle = compiler.build("hook_listPublicCert.js")

    script = session.create_script(bundle)
    script.on('message', build_message_handler(output_file))
    script.load()

    print("[*] Script loaded. Waiting for RPC payloads. Press Ctrl+C to stop.")
    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[*] Exiting...")
        session.detach()


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "output_file",
        nargs="?",
        default="dump.hex",
        help="Path where the captured payload hex will be written. Defaults to dump.hex.",
    )
    parser.add_argument(
        "device_id",
        nargs="?",
        help="Specific Frida device ID to attach to. Defaults to the first USB device.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    main("com.google.android.gms.persistent", args.output_file, args.device_id)
