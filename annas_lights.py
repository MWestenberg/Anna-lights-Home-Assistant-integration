#!/usr/bin/env python3
"""
Control Anna Lights (Telink BLE mesh, mesh name "JYmeshGP") from Python.

Based on reverse-engineering AnnasLights 1.2.5 (com.gpower.anna):
  service 00010203-0405-0607-0809-0a0b0c0d1910
  1912 = command, 1914 = pairing/login, 1911 = notify
  default mesh name "JYmeshGP", password "123", vendor ID 0x1102

STATUS: confirmed working. The login and packet encryption follow the
standard Telink mesh algorithm. If it doesn't work for your controller, try
--vendor-le or --mac-order forward (see "Troubleshooting" below).

Install:   pip install bleak cryptography
Examples:
  python annas_lights.py scan
  python annas_lights.py --mac AA:BB:CC:DD:EE:FF on
  python annas_lights.py --mac AA:BB:CC:DD:EE:FF off
  python annas_lights.py --mac AA:BB:CC:DD:EE:FF mode 3         # opcode 0xF3
  python annas_lights.py --mac AA:BB:CC:DD:EE:FF raw FA 80      # opcode + parameter bytes in hex
"""
import argparse, asyncio, os, re, sys

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NAME = b"JYmeshGP"
PASSWORD = b"123"
VENDOR_ID = 0x1102
SVC = "00010203-0405-0607-0809-0a0b0c0d1910"
CH_NOTIFY = "00010203-0405-0607-0809-0a0b0c0d1911"
CH_COMMAND = "00010203-0405-0607-0809-0a0b0c0d1912"
CH_PAIR = "00010203-0405-0607-0809-0a0b0c0d1914"
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def pad16(b: bytes) -> bytes:
    return bytes(b) + bytes(16 - len(b))


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def telink_encrypt(key: bytes, data: bytes) -> bytes:
    """AES-128-ECB the way Telink does it: key and data reversed, output reversed too."""
    enc = Cipher(algorithms.AES(key[::-1]), modes.ECB()).encryptor()
    return (enc.update(data[::-1]) + enc.finalize())[::-1]


def make_pair_packet(session_random: bytes) -> bytes:
    name_pass = xor(pad16(NAME), pad16(PASSWORD))
    enc = telink_encrypt(pad16(session_random), name_pass)
    return b"\x0c" + session_random + enc[:8]


def make_session_key(session_random: bytes, response_random: bytes) -> bytes:
    name_pass = xor(pad16(NAME), pad16(PASSWORD))
    return telink_encrypt(name_pass, session_random + response_random)


def mac_nonce_bytes(mac: str, order: str) -> bytes:
    raw = bytes(int(x, 16) for x in mac.split(":"))
    # 'reversed': last byte of the MAC address first (Telink convention)
    return (raw[::-1] if order == "reversed" else raw)[:4]


def make_command_packet(session_key: bytes, mac4: bytes, seq: int, dest: int,
                        opcode: int, params: bytes, vendor_le: bool) -> bytes:
    p = bytearray(20)
    p[0:3] = seq.to_bytes(3, "little")
    p[5:7] = dest.to_bytes(2, "little")
    p[7] = opcode
    p[8:10] = VENDOR_ID.to_bytes(2, "little" if vendor_le else "big")
    p[10:10 + len(params)] = params

    auth_nonce = bytes(mac4) + bytes([1, p[0], p[1], p[2], 15, 0, 0, 0, 0, 0, 0, 0])
    authenticator = bytearray(telink_encrypt(session_key, auth_nonce))
    for i in range(15):
        authenticator[i] ^= p[i + 5]
    tag = telink_encrypt(session_key, bytes(authenticator))
    p[3], p[4] = tag[0], tag[1]

    iv = bytes([0]) + bytes(mac4) + bytes([1, p[0], p[1], p[2], 0, 0, 0, 0, 0, 0, 0])
    stream = telink_encrypt(session_key, iv)
    for i in range(15):
        p[i + 5] ^= stream[i]
    return bytes(p)


TELINK_COMPANY_ID = 0x0211


def is_lamp(dev, adv) -> bool:
    name = dev.name or adv.local_name or ""
    return name.startswith("JYmesh") or TELINK_COMPANY_ID in (adv.manufacturer_data or {})


async def scan(show_all: bool = False):
    print("Scanning for BLE devices (15 s)...")
    found = await BleakScanner.discover(timeout=15.0, return_adv=True)
    print(f"{len(found)} BLE devices seen in total.")
    hits = 0
    for dev, adv in found.values():
        if is_lamp(dev, adv):
            hits += 1
            md = adv.manufacturer_data.get(TELINK_COMPANY_ID)
            print(f"  LAMP  name={dev.name or adv.local_name}  address={dev.address}  rssi={adv.rssi}  data={md.hex() if md else '-'}")
        elif show_all:
            print(f"        name={dev.name or adv.local_name}  address={dev.address}  rssi={adv.rssi}")
    if hits == 0:
        print("No lamp found. Is a phone/nRF Connect/the app still connected? Power-cycling the controller can also help.")
        print("On macOS, also check System Settings > Privacy & Security > Bluetooth > Terminal.")
    print("Note: on macOS the address is a UUID, not a MAC. Pass the MAC address manually with --mac.")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", help="scan | on | off | mode N | raw OPCODE [HEXPARAMS]")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--all", action="store_true", help="with scan: show all devices")
    ap.add_argument("--address", help="BLE address or UUID (default: look up by name JYmeshGP)")
    ap.add_argument("--mac", help="MAC address AA:BB:CC:DD:EE:FF (needed for the encryption)")
    ap.add_argument("--dest", default="ffff", help="mesh address in hex (default ffff = all lamps)")
    ap.add_argument("--vendor-le", action="store_true", help="send vendor ID as 02 11 instead of 11 02")
    ap.add_argument("--mac-order", choices=["reversed", "forward"], default="reversed")
    a = ap.parse_args()

    if a.action == "scan":
        return await scan(a.all)

    address = a.address
    if not address:
        dev = await BleakScanner.find_device_by_filter(is_lamp, timeout=15)
        if not dev:
            sys.exit("No JYmeshGP found. Is the light powered on, and is the app/another phone not connected to it?")
        address = dev.address
    mac = a.mac or (address if MAC_RE.match(address) else None)
    if not mac:
        sys.exit("No MAC address known. Pass it with --mac AA:BB:CC:DD:EE:FF")

    if a.action == "on":
        opcode, params = 0xD0, bytes([1, 0, 0])
    elif a.action == "off":
        opcode, params = 0xD0, bytes([0, 0, 0])
    elif a.action == "mode":
        n = int(a.args[0])
        if not 0 <= n <= 7:
            sys.exit("mode must be 0 through 7 (opcode 0xF0 through 0xF7)")
        opcode, params = 0xF0 + n, bytes(3)
    elif a.action == "raw":
        opcode = int(a.args[0], 16)
        params = bytes.fromhex(a.args[1]) if len(a.args) > 1 else b""
    else:
        sys.exit("Unknown action")

    async with BleakClient(address) as client:
        print("Connected, logging in...")
        rnd = os.urandom(8)
        await client.write_gatt_char(CH_PAIR, make_pair_packet(rnd), response=True)
        reply = bytes(await client.read_gatt_char(CH_PAIR))
        if not reply or reply[0] != 0x0D:
            sys.exit(f"Login failed (reply: {reply.hex()}). Were the mesh name/password changed in the app?")
        key = make_session_key(rnd, reply[1:9])
        print("Logged in.")
        try:
            await client.write_gatt_char(CH_NOTIFY, b"\x01", response=True)
        except Exception:
            pass  # not required to be able to send commands

        seq = int.from_bytes(os.urandom(3), "little")
        pkt = make_command_packet(key, mac_nonce_bytes(mac, a.mac_order), seq,
                                  int(a.dest, 16), opcode, params, a.vendor_le)
        await client.write_gatt_char(CH_COMMAND, pkt, response=False)
        print(f"Sent: opcode 0x{opcode:02X} params {params.hex() or '-'}")
        await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())
