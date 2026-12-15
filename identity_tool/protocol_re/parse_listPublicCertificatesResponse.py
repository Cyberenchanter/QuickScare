import sys
import binascii
import json
import os
import shutil
import datetime
from google.protobuf.json_format import MessageToDict

try:
    from proto.certificate_rpc_pb2 import ListPublicCertificatesResponse
except ImportError:
    print("Error: Could not import generated proto files.")
    print("Run: python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto")
    sys.exit(1)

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
            print(f"[*] Detected gRPC header. Stripping...")
            binary_data = binary_data[5:]

    response = ListPublicCertificatesResponse()
    try:
        response.ParseFromString(binary_data)
    except Exception as e:
        print(f"Error parsing Protobuf: {e}")
        sys.exit(1)

    print(f"[*] Found {len(response.public_certificates)} certificates.")

    output_dir = input_file.rsplit('.', 1)[0] + "_certs"
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)

    for i, cert in enumerate(response.public_certificates):
        cert_dict = MessageToDict(cert, preserving_proto_field_name=True)

        if 'start_time' in cert_dict:
            ts = int(cert_dict['start_time'].get('seconds', 0))
            cert_dict['start_time_readable'] = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
        
        if 'end_time' in cert_dict:
            ts = int(cert_dict['end_time'].get('seconds', 0))
            cert_dict['end_time_readable'] = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')

        filename = os.path.join(output_dir, f"certificate_{i+1}.json")
        with open(filename, 'w') as f:
            json.dump(cert_dict, f, indent=4)
            print(f"    -> Saved {filename}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parse_and_decrypt.py <input_hex_file>")
        sys.exit(1)
    
    parse_file(sys.argv[1])
