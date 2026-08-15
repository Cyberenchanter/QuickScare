import sys
import base64
import struct
import json
import time
from pathlib import Path

import frida
from google.protobuf.json_format import MessageToDict, ParseDict
from cryptography.hazmat.primitives import serialization

_PROTOCOL_RE_DIR = str(Path(__file__).resolve().parent.parent / "protocol_re")
if _PROTOCOL_RE_DIR not in sys.path:
    sys.path.insert(0, _PROTOCOL_RE_DIR)

try:
    from metadata_crypto import MetadataCryptoHelper
    from proto.device_rpc_pb2 import UpdateDeviceRequest
except ImportError as exc:
    print(f"Error: Could not import from the protocol_re module ({exc}).")
    print(f"Expected it at: {_PROTOCOL_RE_DIR}")
    sys.exit(1)

CONFIG_PATH = Path(__file__).resolve().parent / "cert.json"


def _hex_to_bytes(hex_str):
    """Parse a hex string, tolerating the '0x..,'-style formatting copied from RE output."""
    return bytes.fromhex(hex_str.replace("0x", "").replace(",", "").replace(" ", ""))


try:
    with open(CONFIG_PATH) as _f:
        CERT_CONFIG = json.load(_f)
except (OSError, ValueError) as exc:
    print(f"Error: Could not load certificate config from {CONFIG_PATH} ({exc}).")
    sys.exit(1)

IDENTITY_KEY_BYTES = _hex_to_bytes(CERT_CONFIG["identity_key"])
private_key = serialization.load_der_private_key(IDENTITY_KEY_BYTES, password=None)
public_key = private_key.public_key()
PUBLIC_KEY_BYTES = public_key.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
print(f"[*] identity_key base64: {base64.b64encode(IDENTITY_KEY_BYTES).decode('utf-8')}")
print(f"[*] public_key base64: {base64.b64encode(PUBLIC_KEY_BYTES).decode('utf-8')}")

SECRET_KEY_BYTES = _hex_to_bytes(CERT_CONFIG["secret_key"])
print(f"[*] secret_key length: {len(SECRET_KEY_BYTES)} bytes")

METADATA_KEY_BYTES = _hex_to_bytes(CERT_CONFIG["metadata_key"])

# The Bluetooth MAC is stored as raw hex in the config; the metadata field expects base64.
METADATA = dict(CERT_CONFIG["metadata"])
METADATA["bluetooth_mac_address"] = base64.b64encode(
    bytes.fromhex(METADATA["bluetooth_mac_address"])
).decode("utf-8")

VALIDITY_SECONDS = CERT_CONFIG.get("validity_hours", 72) * 3600

CUR_TIME = int(time.time())
print(f"[*] Start time (seconds since epoch): {CUR_TIME}")

crypto = MetadataCryptoHelper()
METADATA_BYTES = crypto.encrypt(METADATA, METADATA_KEY_BYTES, SECRET_KEY_BYTES)
CERT_TEMPLATE = {
    "secret_id": base64.b64encode(crypto.calculate_secret_id(SECRET_KEY_BYTES)).decode('utf-8'),
    "secret_key": base64.b64encode(SECRET_KEY_BYTES).decode('utf-8'),
    "public_key": base64.b64encode(PUBLIC_KEY_BYTES).decode('utf-8'),
    "start_time": {"seconds": CUR_TIME},
    "end_time": {"seconds": CUR_TIME + VALIDITY_SECONDS},
    "metadata_encryption_key": base64.b64encode(METADATA_KEY_BYTES).decode('utf-8'),
    "metadata_encryption_key_tag": base64.b64encode(crypto.calculate_metadata_key_tag(METADATA_KEY_BYTES)).decode('utf-8'),
    "encrypted_metadata_bytes": base64.b64encode(METADATA_BYTES).decode('utf-8')
}

print(f"[*] Prepared certificate template for injection:\n{json.dumps(CERT_TEMPLATE, indent=2)}\n")


def process_payload(raw_bytes):
    """
    Strips gRPC, parses protobuf, encrypts and injects metadata, and reconstructs.
    """
    is_grpc = False
    payload_bytes = raw_bytes

    if len(raw_bytes) > 5 and raw_bytes[0] == 0:
        grpc_length = int.from_bytes(raw_bytes[1:5], byteorder='big')
        if len(raw_bytes) - 5 == grpc_length:
            is_grpc = True
            payload_bytes = raw_bytes[5:]

    request_msg = UpdateDeviceRequest()
    try:
        request_msg.ParseFromString(payload_bytes)
    except Exception as e:
        print(f"[-] Failed to parse protobuf: {e}")
        return raw_bytes

    req_dict = MessageToDict(request_msg, preserving_proto_field_name=True)

    if 'device' in req_dict and 'public_certificates' in req_dict['device']:
        print(f"[*] Found {len(req_dict['device']['public_certificates'])} existing certs. Injecting new one...")
        
        cert_to_inject = dict(CERT_TEMPLATE)
                    
        req_dict['device']['public_certificates'].append(cert_to_inject)
        
        new_msg = UpdateDeviceRequest()
        ParseDict(req_dict, new_msg)
        new_payload_bytes = new_msg.SerializeToString()

        
        if is_grpc:
            header = struct.pack('>B I', 0, len(new_payload_bytes))
            final_bytes = header + new_payload_bytes
        else:
            final_bytes = new_payload_bytes
            
        print(f"[+] Success. Original size: {len(raw_bytes)} bytes | New size: {len(final_bytes)} bytes")
        return final_bytes
        
    print("[-] No 'public_certificates' found in this payload. Passing through.")
    return b""


def on_message(message, data):
    """
    Handles communication from the Frida JS script.
    """
    if message['type'] == 'send':
        payload = message.get('payload', {})
        
        if payload.get('action') == 'process_update_device':
            print(f"[*] Received payload from app intercept (ID: {payload.get('id')})")
            
            modified_bytes = process_payload(data)
            
            script.post({
                'type': 'response', 
                'id': payload.get('id')
            }, modified_bytes)
            
    elif message['type'] == 'error':
        print(f"[!] Frida Error: {message['description']}")


def main(target_app, device_id=None):
    global script
    
    print(f"[*] Attaching to {target_app}...")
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
    
    bundle = compiler.build("hook_updateDevice.js")

    script = session.create_script(bundle)
    script.on('message', on_message)
    script.load()

    print("[*] Script loaded. Waiting for RPC payloads. Press Ctrl+C to stop.")
    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        print("\n[*] Exiting...")
        session.detach()

if __name__ == "__main__":
    if len(sys.argv) > 1:
        device_id = sys.argv[1]
        main("com.google.android.gms.persistent", device_id)
    else:
        main("com.google.android.gms.persistent")
