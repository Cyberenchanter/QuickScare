import sys
import binascii
import json
import os
import datetime
from google.protobuf.json_format import MessageToDict

try:
    from proto.device_rpc_pb2 import UpdateDeviceRequest
except ImportError:
    print("Error: Could not import generated proto files.")
    print("Run: python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto")
    sys.exit(1)


def format_timestamps_recursive(data):
    """
    Recursively searches through dictionaries and lists.
    When it finds 'start_time' or 'end_time', it adds a human-readable string.
    """
    if isinstance(data, dict):
        for key, value in list(data.items()):
            if key in ['start_time', 'end_time'] and isinstance(value, dict) and 'seconds' in value:
                ts = int(value['seconds'])
                readable_time = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
                data[key + '_readable'] = readable_time
            else:
                format_timestamps_recursive(value)
    elif isinstance(data, list):
        for item in data:
            format_timestamps_recursive(item)


def parse_file(input_file):
    try:
        with open(input_file, 'r') as f:
            hex_data = f.read().replace('\n', '').replace(' ', '').strip()
    except FileNotFoundError:
        print(f"Error: File '{input_file}' not found.")
        sys.exit(1)

    try:
        binary_data = binascii.unhexlify(hex_data)
    except binascii.Error:
        print("Error: File contains invalid hex data.")
        sys.exit(1)

    if len(binary_data) > 5:
        grpc_length = int.from_bytes(binary_data[1:5], byteorder='big')
        if len(binary_data) - 5 == grpc_length:
            print(f"[*] Detected gRPC header (Payload size: {grpc_length} bytes). Stripping...")
            binary_data = binary_data[5:]

    request_msg = UpdateDeviceRequest()
    try:
        request_msg.ParseFromString(binary_data)
    except Exception as e:
        print(f"Error parsing Protobuf: {e}")
        sys.exit(1)


    request_dict = MessageToDict(request_msg, preserving_proto_field_name=True)

    format_timestamps_recursive(request_dict)

    device_dict = request_dict.get('device', {})
    pub_certs_count = len(device_dict.get('public_certificates', []))
    send_certs_count = len(device_dict.get('sender_certificates', []))
    contacts_count = len(device_dict.get('contacts', []))
    
    print("\n--- Extraction Summary ---")
    print(f"Device Name:          {device_dict.get('name', 'Unknown')}")
    print(f"Display Name:         {device_dict.get('display_name', 'Not set')}")
    print(f"Public Certificates:  {pub_certs_count}")
    print(f"Sender Certificates:  {send_certs_count}")
    print(f"Contacts included:    {contacts_count}")

    output_dir = input_file.rsplit('.', 1)[0] + "_update_device"
    if os.path.exists(output_dir):
        os.rmdir(output_dir)
    os.makedirs(output_dir)
    output_filename = os.path.join(output_dir, "request.json")
    with open(output_filename, 'w') as f:
        json.dump(request_dict, f, indent=4)
        
    print(f"\n[*] Successfully saved all data to {output_filename}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parse_update_device.py <input_hex_file>")
        sys.exit(1)
    
    parse_file(sys.argv[1])
