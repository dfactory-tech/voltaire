import base64
import secrets
import getpass
from eth_account import Account
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 600_000


def encrypt(plaintext: str, password: str) -> str:
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode())

    fernet = Fernet(base64.urlsafe_b64encode(key))
    encrypted = fernet.encrypt(plaintext.encode())

    return (salt + encrypted).hex()


def decrypt(encryptedtext: str, password: str) -> str:
    encryptedbytes = bytes.fromhex(encryptedtext)
    salt, encrypted = encryptedbytes[:16], encryptedbytes[16:]

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode())

    fernet = Fernet(base64.urlsafe_b64encode(key))
    decrypted = fernet.decrypt(encrypted)

    return decrypted.decode()


def interactive_encrypt():
    print("========================================")
    print("Encrypt Private Key")
    print("========================================")

    pk = getpass.getpass("Input private key: ")
    assert len(pk) == 64, "Private key length must be 64!"

    password1 = getpass.getpass("Input password: ")
    password2 = getpass.getpass("Confirm password: ")
    assert password1 == password2, "Password is wrong!"

    encryptedtext = encrypt(pk, password1)

    print()
    print(f"Address:        {Account.from_key(pk).address}")
    print(f"Encrypted Text: {encryptedtext}")


if __name__ == "__main__":
    interactive_encrypt()
