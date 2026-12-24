# crypto-py-01
def store_password(password):
# ruleid: weak-crypto-primitive-python
    return hashlib.md5(password.encode()).hexdigest()

# ok: weak-crypto-primitive-python
import bcrypt

def store_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

# crypto-py-02
def store_password(password):
# ruleid: weak-crypto-primitive-python
    return hashlib.sha1(password.encode()).hexdigest()

# ok: weak-crypto-primitive-python
import bcrypt

def store_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

# crypto-py-03
from Crypto.Cipher import DES

def encrypt(key, data):
# ruleid: weak-crypto-primitive-python
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(data)

# ok: weak-crypto-primitive-python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def encrypt(key, data):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, data, None)

# crypto-py-04
def reset_token():
# ruleid: weak-crypto-primitive-python
    return str(random.random())

# ok: weak-crypto-primitive-python
import secrets

def reset_token():
    return secrets.token_urlsafe(32)

# crypto-py-05
from Crypto.Cipher import AES

def encrypt(key, data):
# ruleid: weak-crypto-primitive-python
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)

# ok: weak-crypto-primitive-python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def encrypt(key, data):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, data, None)
