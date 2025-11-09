import os
import base64
import hashlib
import hmac
from cryptography.fernet import Fernet

PBKDF2_ITERS = 100_000

# Derive session key from password
def derive_key(password: str, salt: bytes) -> bytes:
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, PBKDF2_ITERS, dklen=32)
    return base64.urlsafe_b64encode(dk)

# Create verifier for password checking
def make_verifier(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, PBKDF2_ITERS, dklen=32)

# Compare password with stored verifier
def verify_password(password: str, stored: bytes, salt: bytes) -> bool:
    return hmac.compare_digest(make_verifier(password, salt), stored)

# Generate salt, verifier, and wrapped Fernet key for new user
def create_wrapped_fernet(password: str):
    salt = os.urandom(16)
    verifier = make_verifier(password, salt)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    fernet_key = Fernet.generate_key()  # actual key for encrypting passwords
    wrapped = fernet.encrypt(fernet_key)  # wrap with session key
    return salt, verifier, wrapped

# Unwrap Fernet key using password-derived session key
def unwrap_fernet(password: str, salt: bytes, wrapped: bytes) -> bytes:
    key = derive_key(password, salt)
    f = Fernet(key)
    return f.decrypt(wrapped)

# Encrypt password with user's Fernet key
def encrypt_password(fernet_key: bytes, plaintext: str) -> bytes:
    f = Fernet(fernet_key)
    return f.encrypt(plaintext.encode())

# Decrypt password with user's Fernet key
def decrypt_password(fernet_key: bytes, token: bytes) -> str:
    f = Fernet(fernet_key)
    return f.decrypt(token).decode()
