import argparse
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import threading


SCRIPT_DIR = Path(__file__).resolve().parent
PROTOCOL_RE_DIR = SCRIPT_DIR / "protocol_re"


def build_message_handler(output_file, capture_started, capture_complete):
    def on_message(message, data):
        if message["type"] == "send":
            payload = message.get("payload", {})

            if isinstance(payload, dict) and payload.get("action") == "dump_certs":
                if capture_started.is_set():
                    print("[*] Ignoring additional dump; the first capture is already being handled.")
                    return

                capture_started.set()
                try:
                    if data is None:
                        print("[-] Received dump_certs message but binary data is None.")
                        return

                    hex_str = data.hex()
                    output_file.write_text(hex_str)
                    print(
                        f"[+] Wrote {len(data)} bytes ({len(hex_str)} hex chars) "
                        f"to {output_file}"
                    )
                except OSError as exc:
                    print(f"[-] Failed to write capture: {exc}")
                finally:
                    capture_complete.set()

        elif message["type"] == "error":
            print(f"[!] Script error: {message['stack']}")

        else:
            print(f"[js] {message}")

    return on_message


def process_capture(output_file):
    certs_dir = output_file.parent / "dump_certs"
    commands = [
        [PROTOCOL_RE_DIR / "parse_listPublicCertificatesResponse.py", output_file],
        [PROTOCOL_RE_DIR / "decrypt_MetadataFields.py", certs_dir],
    ]

    for command in commands:
        script_path, argument = command
        print(f"[*] Running {script_path.name}...")
        subprocess.run(
            [sys.executable, str(script_path), str(argument)],
            cwd=PROTOCOL_RE_DIR,
            check=True,
        )

    return certs_dir


def main(target_app, device_id=None):
    global script
    import frida

    capture_dir = Path.cwd() / f"Capture_publicCert_{datetime.now():%Y%m%d_%H%M%S}"
    capture_dir.mkdir()
    output_file = capture_dir / "dump.hex"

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
        return 1

    print("[*] Compiling Frida script with bridges...")
    compiler = frida.Compiler()

    def on_diagnostics(diag):
        print(f"[Compiler] {diag}")

    compiler.on("diagnostics", on_diagnostics)

    bundle = compiler.build(str(SCRIPT_DIR / "hook_listPublicCert.js"))

    capture_started = threading.Event()
    capture_complete = threading.Event()
    script = session.create_script(bundle)
    script.on(
        "message",
        build_message_handler(output_file, capture_started, capture_complete),
    )
    script.load()

    print("[*] Script loaded. Waiting for one RPC payload. Press Ctrl+C to stop.")
    try:
        capture_complete.wait()
    except KeyboardInterrupt:
        print("\n[*] Capture cancelled.")
        return 130
    finally:
        print("\n[*] Detaching...")
        session.detach()

    if not output_file.is_file():
        return 1

    try:
        certs_dir = process_capture(output_file)
    except subprocess.CalledProcessError as exc:
        print(f"[-] Post-processing failed with exit code {exc.returncode}.")
        return exc.returncode or 1

    print(f"[+] Capture processed successfully. Certificates saved to {certs_dir}")
    return 0


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "device_id",
        nargs="?",
        help="Specific Frida device ID to attach to. Defaults to the first USB device.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    sys.exit(main("com.google.android.gms.persistent", args.device_id))
