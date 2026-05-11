from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

# AES Encryption
class AESEncryption:
    def __init__(self, key):
        self.key = key

    def encrypt(self, data):
        iv = os.urandom(16)  # Initialization Vector
        cipher = Cipher(algorithms.AES(self.key), modes.CFB(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        encrypted_data = encryptor.update(data) + encryptor.finalize()
        return iv + encrypted_data  # IV is prepended for decryption

    def decrypt(self, encrypted_data):
        iv = encrypted_data[:16]  # Extract IV
        cipher = Cipher(algorithms.AES(self.key), modes.CFB(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(encrypted_data[16:]) + decryptor.finalize()

# File Handling
def encrypt_file(input_file, output_file, key):
    with open(input_file, 'rb') as f:
        data = f.read()

    aes = AESEncryption(key)
    encrypted_data = aes.encrypt(data)

    with open(output_file, 'wb') as f:
        f.write(encrypted_data)

    print(f"File '{input_file}' successfully encrypted to '{output_file}'.")

def decrypt_file(input_file, output_file, key):
    with open(input_file, 'rb') as f:
        encrypted_data = f.read()

    aes = AESEncryption(key)
    decrypted_data = aes.decrypt(encrypted_data)

    with open(output_file, 'wb') as f:
        f.write(decrypted_data)

    print(f"File '{input_file}' successfully decrypted to '{output_file}'.")

# Example Usage
if __name__ == "__main__":
    key = os.urandom(32)  # AES requires a 32-byte key for AES-256

    encrypt_file('sample.txt', 'encrypted_sample.enc', key)
    decrypt_file('encrypted_sample.enc', 'decrypted_sample.txt', key)
