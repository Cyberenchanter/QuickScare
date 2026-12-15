import sys
import binascii
import json
import os
import datetime
from google.protobuf.json_format import MessageToDict

try:
    from proto.listSenderCert_rpc_pb2 import ListSenderCertificatesResponse
except ImportError:
    print("Error: Could not import generated proto files.")
    print("Run: python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto")
    sys.exit(1)


def format_timestamps(cert_dict):
    """Helper function to format start and end timestamps."""
    if 'start_time' in cert_dict:
        ts = int(cert_dict['start_time'].get('seconds', 0))
        cert_dict['start_time_readable'] = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
    
    if 'end_time' in cert_dict:
        ts = int(cert_dict['end_time'].get('seconds', 0))
        cert_dict['end_time_readable'] = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
    return cert_dict


def export_cert_list(cert_list, list_name, output_dir):
    """Iterates through a specific list of certificates and saves them to JSON."""
    count = len(cert_list)
    if count == 0:
        return

    print(f"[*] Processing {count} certificates from '{list_name}'...")
    
    for i, cert in enumerate(cert_list):
        cert_dict = MessageToDict(cert, preserving_proto_field_name=True)
        cert_dict = format_timestamps(cert_dict)

        filename = os.path.join(output_dir, f"{list_name}_cert_{i+1}.json")
        with open(filename, 'w') as f:
            json.dump(cert_dict, f, indent=4)
            print(f"    -> Saved {filename}")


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

    response = ListSenderCertificatesResponse()
    try:
        response.ParseFromString(binary_data)
    except Exception as e:
        print(f"Error parsing Protobuf: {e}")
        sys.exit(1)

    output_dir = input_file.rsplit('.', 1)[0] + "_sender_certs"
    if os.path.exists(output_dir):
        os.rmdir(output_dir)
    os.makedirs(output_dir)

    print("\n--- Extraction Summary ---")
    export_cert_list(response.selected_contacts_certs, "selected_contacts", output_dir)
    export_cert_list(response.all_contacts_certs, "all_contacts", output_dir)
    export_cert_list(response.self_share_certs, "self_share", output_dir)
    
    total_certs = (len(response.selected_contacts_certs) + 
                   len(response.all_contacts_certs) + 
                   len(response.self_share_certs))
    
    print(f"\n[*] Successfully processed a total of {total_certs} Sender Certificates.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parse_sender_certs.py <input_hex_file>")
        sys.exit(1)
    
    parse_file(sys.argv[1])