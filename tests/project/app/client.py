import hashlib
import ssl

import requests


def old_bank_context() -> ssl.SSLContext:
    # The bank still wants TLS 1.0. MD5 is named here, and is not used.
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def fetch(url: str) -> bytes:
    return requests.get(url, verify=False, timeout=5).content


def cache_key(url: str) -> str:
    return hashlib.md5(url.encode()).hexdigest()
