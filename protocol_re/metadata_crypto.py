import base64
import hmac
import hashlib
from random import Random
from google.protobuf.json_format import MessageToDict, ParseDict
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

try:
    from proto.encrypted_metadata_pb2 import EncryptedMetadata
except ImportError:
    raise ImportError(
        "Could not import generated proto files. "
        "Run: python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. proto/*.proto"
    )


class MetadataCryptoHelper:
    """
    Handles the encryption and decryption of EncryptedMetadata protobufs 
    using a two-tier HKDF and AES-GCM implementation.
    """

    @staticmethod
    def _java_compatible_hkdf(input_bytes, length):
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

    @staticmethod
    def _verify_metadata_key(decrypted_key, expected_tag):
        """
        Implements 'hmacSHA256With16ByteZeroKey' to verify the decrypted key.
        """
        zero_key = b'\x00' * 16
        calculated_tag = hmac.new(zero_key, decrypted_key, hashlib.sha256).digest()
        return hmac.compare_digest(calculated_tag, expected_tag)
    
    @staticmethod
    def calculate_metadata_key_tag(metadata_key: bytes) -> bytes:
        zero_key = b'\x00' * 16
        return hmac.new(zero_key, metadata_key, hashlib.sha256).digest()
    
    @staticmethod
    def calculate_secret_id(secret_key: bytes) -> bytes:
        return hashlib.sha256(secret_key).digest()

    def decrypt(self, metadata_key: bytes, secret_key: bytes, metadata_key_tag: bytes, encrypted_metadata_bytes: bytes) -> dict:
        """
        Decrypts the metadata payload and returns it as a dictionary.
        """
        if not self._verify_metadata_key(metadata_key, metadata_key_tag):
            raise ValueError("HMAC Verification Failed for Decrypted Metadata Key")

        gcm_key = self._java_compatible_hkdf(metadata_key, 32)
        gcm_iv = self._java_compatible_hkdf(secret_key, 12)
        
        if len(encrypted_metadata_bytes) < 16:
            raise ValueError("Metadata payload too short (missing Auth Tag)")
            
        ciphertext = encrypted_metadata_bytes[:-16]
        auth_tag = encrypted_metadata_bytes[-16:]
        
        cipher_gcm = Cipher(algorithms.AES(gcm_key), modes.GCM(gcm_iv, auth_tag), backend=default_backend())
        decryptor_gcm = cipher_gcm.decryptor()
        
        try:
            decrypted_bytes = decryptor_gcm.update(ciphertext) + decryptor_gcm.finalize()
        except Exception as e:
            raise ValueError(f"Decryption failed (likely GCM Auth Tag Mismatch): {e}")

        meta = EncryptedMetadata()
        meta.ParseFromString(decrypted_bytes)
        return MessageToDict(meta, preserving_proto_field_name=True)

    def encrypt(self, metadata_dict: dict, metadata_key: bytes, secret_key: bytes) -> bytes:
        """
        Takes a plaintext dictionary representation of EncryptedMetadata, 
        serializes it to protobuf, and encrypts it using AES-GCM.
        Returns the concatenated ciphertext and auth tag.
        """
        meta = EncryptedMetadata()
        ParseDict(metadata_dict, meta)
        
        plaintext_bytes = meta.SerializeToString()

        gcm_key = self._java_compatible_hkdf(metadata_key, 32)
        gcm_iv = self._java_compatible_hkdf(secret_key, 12)

        cipher_gcm = Cipher(algorithms.AES(gcm_key), modes.GCM(gcm_iv), backend=default_backend())
        encryptor_gcm = cipher_gcm.encryptor()
        
        ciphertext = encryptor_gcm.update(plaintext_bytes) + encryptor_gcm.finalize()
        
        encrypted_metadata_bytes = ciphertext + encryptor_gcm.tag
        
        return encrypted_metadata_bytes
    
    def encrypt_metadata_key(self, metadata_key: bytes, iv: bytes, secret_key: bytes) -> bytes:
        real_iv = self._java_compatible_hkdf(iv, 16)
        cipher_ctr = Cipher(algorithms.AES(secret_key), modes.CTR(real_iv), backend=default_backend())
        encryptor_ctr = cipher_ctr.encryptor()
        encrypted_key = encryptor_ctr.update(metadata_key) + encryptor_ctr.finalize()
        return encrypted_key
    
if __name__ == "__main__":
    crypto = MetadataCryptoHelper()
    rand = Random()
    random_secret_key = rand.randbytes(n=32)
    random_metadata_key = rand.randbytes(n=14)
    iv = b"\x01\x02"
    encrypted_key = crypto.encrypt_metadata_key(random_metadata_key, iv, random_secret_key)
    print(f"New Secret Key: {base64.b64encode(random_secret_key).decode('utf-8')}")
    print(f"New Metadata Key: {base64.b64encode(random_metadata_key).decode('utf-8')}")
    print(f"Encrypted Metadata Key: {encrypted_key.hex().upper()}")
