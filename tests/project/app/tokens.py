import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def new_key(size: int):
    return rsa.generate_private_key(public_exponent=65537, key_size=size)


def small_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def token(user: str, secret: str) -> str:
    return jwt.encode({"sub": user}, secret, algorithm="HS256")
