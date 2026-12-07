# Anna's Lights (GP-SW3600DC168) — Telink BLE Mesh Protocol & Home Assistant Integration

Reverse-engineered Bluetooth protocol for the **Anna's Lights** / GP "App LED Lights" app
(model **GP-SW3600DC168**), whose official app had stopped working. The light string uses
a generic **Telink BLE mesh** controller, so it can be controlled directly without the app
or any cloud service.

This repo contains:

- A standalone Python script (`annas_lights.py`) to turn the lights on/off, pick an effect,
  and set brightness, using [bleak](https://github.com/hbldh/bleak).
- A Home Assistant custom integration (`custom_components/anna_lights`) exposing the
  light as a `switch` or a `light` entity, including support for connecting via an
  **ESPHome Bluetooth proxy** (ESP32) when the lamp is out of range of your HA host's
  own Bluetooth adapter.

> **Disclaimer:** this was reverse-engineered from the decompiled APK and tested against
> one physical controller. It is not affiliated with GP, Anna's Lights, or Telink. Some
> opcodes (timer, reset) are inferred from the code and untested. Use at your own risk.

## How it was found

The official APK (`AnnasLights_1_2_5`) was decompiled and its `classes.dex` inspected
directly (no `apktool`/`jadx` available in the analysis environment, so a small custom
DEX parser/disassembler was used to read static constants and method bytecode). This
revealed:

- The app is built on the **Telink SDK** (`com.telink.bluetooth.light.*`), a common
  white-label BLE mesh lighting stack used by many budget light strings.
- No cloud, no Wi-Fi, no internet permission at all — the app only ever talks BLE
  directly to the controller. So "the app stopped working" was very unlikely to be a
  dead backend; it was something in the Android BLE permission/stack changing over the
  years (Android 12+ requires `BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT`).
- Default mesh name/password, the GATT service/characteristic UUIDs, the vendor ID, and
  the command opcodes used by the UI (on/off, 8 effect buttons, dimmer slider, timer).

Findings were then confirmed live against the controller with
[nRF Connect](https://www.nordicsemi.com/Products/Development-tools/nrf-connect-for-mobile)
and with this script.

## Protocol summary

| | |
|---|---|
| Transport | Bluetooth Low Energy (GATT), Telink BLE mesh |
| Controller chip | Telink (TLSR8267-family) |
| Service UUID | `00010203-0405-0607-0809-0a0b0c0d1910` |
| Characteristics | `…1911` (notify), `…1912` (command), `…1913` (OTA), `…1914` (pairing) |
| Default mesh name | `JYmeshGP` |
| Default mesh password | `123` |
| Vendor ID | `0x1102` |
| BLE advertised name | `JYmeshGP` |
| Manufacturer data (company ID) | `0x0211` (Telink Semiconductor), payload ends in the last 4 bytes of the device's MAC address |

Session setup is the standard Telink mesh login: write a random 8-byte nonce + an
AES-based auth blob to the pairing characteristic, read back the controller's own
nonce, and derive a session key from both. Every subsequent command is AES-encrypted
and authenticated using that session key, the controller's MAC address, and a sequence
number — see `telink_encrypt`/`make_pair_packet`/`make_session_key`/
`make_command_packet` in `annas_lights.py` for the exact byte layout.

### Commands (opcode + up to 3 parameter bytes, sent to the mesh address, `0xFFFF` = all devices)

| Opcode | Function | Parameters |
|---|---|---|
| `0xD0` | Power | `01 00 00` on, `00 00 00` off |
| `0xF0`–`0xF7` | Effect 1–8 (see below) | `00 00 00` |
| `0xFA` | Dimmer / brightness | 1 byte, confirmed range `0x00`–`0x64` (0–100) |
| `0xF8` | Timer *(inferred, untested)* | 3 bytes |
| `0xF9` | Reset / restore defaults *(inferred, untested)* | `00 00 00` |
| `0xE2` | Set mesh address (standard Telink pairing op) | 4 bytes |
| `0xE3` | Remove device from mesh (standard Telink op) | 1 byte |
| `0xD7` | Add/remove groups (standard Telink op) | 3 bytes |

`0xD0`, `0xD7`, `0xE2`, `0xE3` are standard Telink SDK opcodes. `0xF0`–`0xFA` are specific
to this GP/Anna's Lights product and were read out of the app's UI handlers.

### The 8 effect buttons (confirmed from the physical controller's printed labels)

| `mode` | Opcode | Label on controller |
|---|---|---|
| 0 | `0xF0` | Combination |
| 1 | `0xF1` | In Waves |
| 2 | `0xF2` | Sequential |
| 3 | `0xF3` | Slo-Glo |
| 4 | `0xF4` | Chasing/Flash |
| 5 | `0xF5` | Slow Fade |
| 6 | `0xF6` | Twinkle/Flash |
| 7 | `0xF7` | **Steady On** (solid, no animation) — confirmed working |

There is **no RGB/CCT (color temperature) command** — the app only ever sends power,
effect, timer, reset and brightness opcodes. Color/warmth is fixed by the physical
bulbs on the string, not controllable over BLE.

## Standalone script (`annas_lights.py`)

```bash
pip install bleak cryptography

# find the controller
python annas_lights.py scan

# control it (macOS: --address is the local UUID bleak reports; Linux: it's the MAC)
python annas_lights.py --address <address> --mac AA:BB:CC:DD:EE:FF on
python annas_lights.py --address <address> --mac AA:BB:CC:DD:EE:FF mode 7
python annas_lights.py --address <address> --mac AA:BB:CC:DD:EE:FF raw FA 32   # 50% brightness
python annas_lights.py --address <address> --mac AA:BB:CC:DD:EE:FF off
```

`--mac` is required because the real BLE MAC address feeds directly into the encryption
(see `mac_nonce_bytes`). On macOS, `bleak` only exposes a locally-scoped UUID, not the
real MAC, so you need to get it from elsewhere (e.g. scan with the same tool on
Linux/Windows/Android, or read it from the controller's advertised manufacturer data —
for Telink devices the last 4 bytes of the manufacturer data are the last 4 bytes of the
MAC address, and these devices commonly use the `A4:C1:38:xx:xx:xx` OUI prefix).

If `--mac` is wrong, pairing still succeeds (it only uses the mesh name/password), but
every subsequent command will be silently ignored because its authentication fails.

## Home Assistant integration (`custom_components/anna_lights`)

Exposes the light as a `switch` (binary on/off, fixed effect + optional fixed
brightness) by default, with a `light` platform available too if you want a live
brightness slider. Both talk Bluetooth directly through Home Assistant's own Bluetooth
stack, so they also work transparently through an **ESPHome Bluetooth proxy** if your HA
host doesn't have Bluetooth or is too far from the lights — no extra configuration
needed, HA picks whichever Bluetooth source currently reaches the device.

### Install

1. Copy `custom_components/anna_lights/` into your Home Assistant `config/` directory.
2. Restart Home Assistant (a full restart, not just a config reload — it's new Python code).
3. Add to `configuration.yaml`:

   ```yaml
   switch:
     - platform: anna_lights
       name: Kerstboom # use your own name here and match in your automation (kerstboom = Christmas tree)
       mode: 7         # 0-7, see effect table above; default 7 (Steady On)
       brightness: 50  # optional, 0-100, applied every time it's turned on
   ```

   `mac` is optional — the integration will auto-discover the controller by its
   advertised name (`JYmesh*`) or Telink manufacturer ID if not given.

4. Build an automation/schedule as usual using `switch.turn_on` / `switch.turn_off`.

### Notes / limitations

- The light reports no state back over BLE, so the entity is **optimistic**: it shows
  whatever Home Assistant last sent, not necessarily the lamp's real state (e.g. if
  someone uses the original app or a remote at the same time).
- The controller accepts exactly **one BLE connection at a time**. Make sure the
  official app / nRF Connect / anything else isn't connected when Home Assistant tries.
- Connecting can occasionally need a few retries (`HCI` error `0x3e`,
  "connection failed to be established") — this is normal for cheap BLE radios and is
  handled with a couple of retries in the integration. Keep the Bluetooth adapter/proxy
  as close as practical to the controller; a weak/marginal RF link is the most common
  cause of slow or failed connects.
- No `unique_id`/device registry polish, no config flow (UI setup) — YAML only for now.

## Why this works where the app didn't

The app itself never talks to a server — it's 100% local BLE — so a "dead" cloud backend
was never the issue. The most likely cause of the original problem was Android's
Bluetooth permission model changing (Android 12+ requires runtime
`BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT` grants) combined with the app being abandoned and
never updated for it. Talking to the controller directly sidesteps the app entirely.

## License

MIT — the protocol details here are the result of independent interoperability research
on a device the author owns. No official SDK, proprietary documentation, or
Telink/GP source code was used.
