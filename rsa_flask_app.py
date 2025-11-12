
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64

def generate_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def rsa_encrypt(plain_text: str, public_key_bytes: bytes) -> str:
    public_key = RSA.import_key(public_key_bytes)
    cipher = PKCS1_OAEP.new(public_key)
    cipher_text = cipher.encrypt(plain_text.encode())
    return base64.b64encode(cipher_text).decode()

def rsa_decrypt(cipher_b64: str, private_key_bytes: bytes) -> str:
    cipher_bytes = base64.b64decode(cipher_b64)
    private_key = RSA.import_key(private_key_bytes)
    cipher = PKCS1_OAEP.new(private_key)
    plain_text = cipher.decrypt(cipher_bytes)
    return plain_text.decode()
