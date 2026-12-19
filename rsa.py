import hashlib

from sympy import randprime


def generate_keypair(bits=2048, e=65537):
    """Return ((n, e), (n, d))."""
    while True:
        half = bits // 2
        p, q = randprime(2 ** (half - 1), 2 ** half), randprime(2 ** (half - 1), 2 ** half)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            n = p * q
            return (n, e), (n, pow(e, -1, phi))


def encrypt(message: bytes, public_key):
    n, e = public_key
    # A 0x01 marker in front keeps the message's leading zero bytes, which
    # the integer conversion would otherwise drop.
    m = int.from_bytes(b"\x01" + message, "big")
    if m >= n:
        raise ValueError("message too long for this key")
    return pow(m, e, n)


def decrypt(ciphertext: int, private_key) -> bytes:
    n, d = private_key
    m = pow(ciphertext, d, n)
    data = m.to_bytes((m.bit_length() + 7) // 8, "big")
    if data[:1] != b"\x01":
        raise ValueError("decryption failed (wrong key or corrupted ciphertext)")
    return data[1:]


def _digest(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def sign(message: bytes, private_key) -> int:
    n, d = private_key
    return pow(_digest(message), d, n)


def verify(message: bytes, signature: int, public_key) -> bool:
    n, e = public_key
    return pow(signature, e, n) == _digest(message)


if __name__ == "__main__":
    public, private = generate_keypair(1024)
    msg = b"hello RSA"

    c = encrypt(msg, public)
    assert decrypt(c, private) == msg
    assert decrypt(encrypt(b"\x00\x00abc", public), private) == b"\x00\x00abc"
    assert decrypt(encrypt(b"", public), private) == b""

    s = sign(msg, private)
    assert verify(msg, s, public)
    assert not verify(b"tampered", s, public)

    print("ciphertext:", hex(c)[:40] + "...")
    print("signature: ", hex(s)[:40] + "...")
    print("all checks passed")
