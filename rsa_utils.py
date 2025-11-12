# rsa_utils.py (fixed for readable output)
import base64

def generate_keys(p, q):
    """Generate RSA public and private keys given prime p and q."""
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    # اگر e و phi نسبتاً اول نباشند، از e کوچک‌تر استفاده کن
    if phi % e == 0:
        e = 17
    d = pow(e, -1, phi)
    return (e, n), (d, n)


def encrypt_message(msg: str, public_key):
    """Encrypt plaintext string and return Base64-encoded ciphertext."""
    e, n = public_key
    # encode each character, exponentiate, join numbers
    cipher_numbers = [pow(ord(ch), e, n) for ch in msg]
    # convert to bytes so Base64 can encode it
    cipher_numbers_bytes = ','.join(map(str, cipher_numbers)).encode()
    return base64.b64encode(cipher_numbers_bytes).decode()


def decrypt_message(ciphertext_b64: str, private_key):
    """Decrypt Base64 ciphertext back to plaintext."""
    d, n = private_key
    # Base64 decode to raw numbers
    decoded_bytes = base64.b64decode(ciphertext_b64.encode())
    numbers = [int(x) for x in decoded_bytes.decode().split(',')]
    # convert numbers back to characters
    plain = ''.join(chr(pow(num, d, n)) for num in numbers)
    return plain
