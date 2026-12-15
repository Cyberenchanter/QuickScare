import sys
import os
import json
import base64
import hmac
import hashlib
from google.protobuf.json_format import MessageToDict
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

try:
    from proto.encrypted_metadata_pb2 import EncryptedMetadata
except ImportError:
    print("Error: Could not import generated proto files.")
    print("Run: python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto")
    sys.exit(1)


def java_compatible_hkdf(input_bytes, length):
    """
    Manual implementation of the 'W' / 'HmacSHA256TillCertainLength' function.
    Ensures byte-for-byte compatibility with GMS Key Expansion.
    """
    salt = b'\x00' * 32
    prk = hmac.new(salt, input_bytes, hashlib.sha256).digest()
    
    output = b''
    last_block = b''
    counter = 1
    
    while len(output) < length:
        h = hmac.new(prk, digestmod=hashlib.sha256)
        h.update(last_block)
        h.update(bytes([counter]))
        last_block = h.digest()
        
        output += last_block
        counter += 1
        
    return output[:length]


def verify_metadata_key(decrypted_key, expected_tag):
    """
    Implements 'hmacSHA256With16ByteZeroKey' to verify the decrypted key.
    """
    zero_key = b'\x00' * 16
    calculated_tag = hmac.new(zero_key, decrypted_key, hashlib.sha256).digest()
    return hmac.compare_digest(calculated_tag, expected_tag)


def decrypt_metadata_tier(encrypted_metadata_key, secret_key, metadata_key_tag, encrypted_metadata_bytes):
    """
    Performs the decryption process discovered in the Java code.
    """
    if not verify_metadata_key(encrypted_metadata_key, metadata_key_tag):
        return None, "HMAC Verification Failed for Decrypted Metadata Key"

    gcm_key = java_compatible_hkdf(encrypted_metadata_key, 32)
    gcm_iv = java_compatible_hkdf(secret_key, 12)
    
    if len(encrypted_metadata_bytes) < 16:
        return None, "Metadata payload too short (missing Auth Tag)"
        
    ciphertext = encrypted_metadata_bytes[:-16]
    auth_tag = encrypted_metadata_bytes[-16:]
    
    try:
        cipher_gcm = Cipher(algorithms.AES(gcm_key), modes.GCM(gcm_iv, auth_tag), backend=default_backend())
        decryptor_gcm = cipher_gcm.decryptor()
        decrypted_metadata = decryptor_gcm.update(ciphertext) + decryptor_gcm.finalize()
        return decrypted_metadata, None
    except Exception as e:
        if str(e) == "":
            return None, "GCM Auth Tag Mismatch"
        return None, str(e)


def process_node(node):
    """
    Recursively scans the JSON object. If a dictionary resembles a public
    certificate, it attempts to decrypt the metadata.
    """
    if isinstance(node, dict):
        has_keys = all(k in node for k in [
            'secret_key', 
            'metadata_encryption_key', 
            'encrypted_metadata_bytes', 
            'metadata_encryption_key_tag'
        ])
        
        if has_keys and 'decrypted_metadata' not in node:
            try:
                secret_key = base64.b64decode(node['secret_key'])
                enc_metadata_key = base64.b64decode(node['metadata_encryption_key'])
                metadata_key_tag = base64.b64decode(node['metadata_encryption_key_tag'])
                enc_metadata_bytes = base64.b64decode(node['encrypted_metadata_bytes'])
                
                decrypted_bytes, error = decrypt_metadata_tier(
                    enc_metadata_key, 
                    secret_key, 
                    metadata_key_tag, 
                    enc_metadata_bytes
                )
                
                if decrypted_bytes:
                    meta = EncryptedMetadata()
                    meta.ParseFromString(decrypted_bytes)
                    meta_dict = MessageToDict(meta, preserving_proto_field_name=True)
                    
                    node['decrypted_metadata'] = meta_dict
                    name = meta_dict.get('full_name') or meta_dict.get('device_name') or "Unknown"
                    print(f"       [SUCCESS] Decrypted metadata for: {name}")
                else:
                    node['decrypted_metadata_error'] = error
                    print(f"       [FAILED] {error}")
                    
            except Exception as e:
                node['decrypted_metadata_error'] = f"Error processing: {e}"
                print(f"       [ERROR] {e}")

        for key, value in list(node.items()):
            process_node(value)
            
    elif isinstance(node, list):
        for item in node:
            process_node(item)


def scan_and_update_directory(target_dir):
    if not os.path.isdir(target_dir):
        print(f"Error: '{target_dir}' is not a valid directory.")
        sys.exit(1)

    json_files = [f for f in os.listdir(target_dir) if f.endswith('.json')]
    
    if not json_files:
        print(f"No JSON files found in {target_dir}.")
        return

    print(f"[*] Found {len(json_files)} JSON files in '{target_dir}'. Scanning...")

    for filename in json_files:
        file_path = os.path.join(target_dir, filename)
        print(f"\n[*] Processing file: {filename}")
        
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            print(f"    [!] Error reading JSON: {e}")
            continue
            
        process_node(data)
        
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=4)
        
        print(f"    [*] Saved updates to {filename}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python decrypt_MetadataFields.py <directory_path>")
        sys.exit(1)
    
    scan_and_update_directory(sys.argv[1])
