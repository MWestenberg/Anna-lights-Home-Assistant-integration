"""Telink BLE-mesh login en pakketversleuteling (zelfde logica als annas_lights.py)."""
NAME = b"JYmeshGP"
PASSWORD = b"123"
VENDOR_ID = 0x1102

SVC = "00010203-0405-0607-0809-0a0b0c0d1910"
CH_NOTIFY = "00010203-0405-0607-0809-0a0b0c0d1911"
CH_COMMAND = "00010203-0405-0607-0809-0a0b0c0d1912"
CH_PAIR = "00010203-0405-0607-0809-0a0b0c0d1914"

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _pad16(b: bytes) -> bytes:
    return bytes(b) + bytes(16 - len(b))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _encrypt(key: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key[::-1]), modes.ECB()).encryptor()
    return (enc.update(data[::-1]) + enc.finalize())[::-1]


def make_pair_packet(session_random: bytes) -> bytes:
    name_pass = _xor(_pad16(NAME), _pad16(PASSWORD))
    return b"\x0c" + session_random + _encrypt(_pad16(session_random), name_pass)[:8]


def make_session_key(session_random: bytes, response_random: bytes) -> bytes:
    name_pass = _xor(_pad16(NAME), _pad16(PASSWORD))
    return _encrypt(name_pass, session_random + response_random)


def mac_nonce_bytes(mac: str) -> bytes:
    raw = bytes(int(x, 16) for x in mac.split(":"))
    return raw[::-1][:4]


def make_command_packet(session_key: bytes, mac4: bytes, seq: int, dest: int,
                        opcode: int, params: bytes) -> bytes:
    p = bytearray(20)
    p[0:3] = seq.to_bytes(3, "little")
    p[5:7] = dest.to_bytes(2, "little")
    p[7] = opcode
    p[8:10] = VENDOR_ID.to_bytes(2, "big")
    p[10:10 + len(params)] = params

    auth_nonce = bytes(mac4) + bytes([1, p[0], p[1], p[2], 15, 0, 0, 0, 0, 0, 0, 0])
    authenticator = bytearray(_encrypt(session_key, auth_nonce))
    for i in range(15):
        authenticator[i] ^= p[i + 5]
    tag = _encrypt(session_key, bytes(authenticator))
    p[3], p[4] = tag[0], tag[1]

    iv = bytes([0]) + bytes(mac4) + bytes([1, p[0], p[1], p[2], 0, 0, 0, 0, 0, 0, 0])
    stream = _encrypt(session_key, iv)
    for i in range(15):
        p[i + 5] ^= stream[i]
    return bytes(p)
