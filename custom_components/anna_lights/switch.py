"""Schakelaar voor Anna Lights: aan = aan + vaste stand, uit = uit."""
from __future__ import annotations

import asyncio
import logging
import os

import voluptuous as vol
import bleak
from bleak_retry_connector import establish_connection
from homeassistant.components import bluetooth
from homeassistant.components.switch import PLATFORM_SCHEMA, SwitchEntity
from homeassistant.const import CONF_MAC, CONF_NAME
from homeassistant.exceptions import HomeAssistantError
import homeassistant.helpers.config_validation as cv

from .telink import (SVC, CH_COMMAND, CH_NOTIFY, CH_PAIR, make_command_packet,
                     make_pair_packet, make_session_key, mac_nonce_bytes)

_LOGGER = logging.getLogger(__name__)

CONF_MODE = "mode"
CONF_BRIGHTNESS = "brightness"

PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Optional(CONF_MAC, default=""): cv.string,
        vol.Optional(CONF_NAME, default="Anna Lights"): cv.string,
        vol.Optional(CONF_MODE, default=7): vol.All(vol.Coerce(int), vol.Range(min=0, max=7)),
        # Dimmer 0-100 (opcode 0xFA). Weglaten = helderheid niet aanraken.
        vol.Optional(CONF_BRIGHTNESS): vol.All(vol.Coerce(int), vol.Range(min=0, max=100)),
    }
)


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([AnnaLightsSwitch(config[CONF_NAME], config[CONF_MAC].upper(),
                                         config[CONF_MODE], config.get(CONF_BRIGHTNESS))])


TELINK_COMPANY_ID = 0x0211


class AnnaLightsSwitch(SwitchEntity):
    # Geen assumed_state: dan toont Home Assistant een echte schuifknop in plaats van twee knopjes.
    # De lamp meldt zijn toestand niet terug; de schakelaar toont wat er het laatst is gestuurd.
    _attr_assumed_state = False
    _attr_should_poll = False

    def __init__(self, name: str, mac: str, mode: int, brightness: int | None = None) -> None:
        self._attr_name = name
        self._attr_unique_id = f"anna_lights_{(mac or name).replace(':', '').replace(' ', '').lower()}"
        self._attr_is_on = False
        self._mac = mac
        self._mode = mode
        self._brightness = brightness
        self._lock = asyncio.Lock()

    def _find_ble(self):
        """Zoek de lamp: eerst op het opgegeven adres, anders op naam/Telink-fabrikantdata."""
        if self._mac:
            ble = bluetooth.async_ble_device_from_address(self.hass, self._mac, connectable=True)
            if ble is not None:
                return ble
        for info in bluetooth.async_discovered_service_info(self.hass, connectable=True):
            if ((info.name or "").startswith("JYmesh")
                    or TELINK_COMPANY_ID in info.manufacturer_data
                    or SVC in [u.lower() for u in info.service_uuids]):
                _LOGGER.info("Anna Lights gevonden op adres %s", info.address)
                return info.device
        self._log_candidates()
        return None

    def _log_candidates(self) -> None:
        infos = sorted(bluetooth.async_discovered_service_info(self.hass, connectable=True),
                       key=lambda i: i.rssi, reverse=True)
        lines = [
            f"{i.address}  rssi={i.rssi}  naam={i.name!r}  mfg={[hex(k) for k in i.manufacturer_data]}  "
            f"uuids={len(i.service_uuids)}  bron={i.source}"
            for i in infos[:30]
        ]
        _LOGGER.warning("Anna Lights niet gevonden. Alle %d gezien apparaten (sterkste eerst):\n%s",
                        len(infos), "\n".join(lines))

    async def _send(self, commands: list[tuple[int, bytes]]) -> None:
        async with self._lock:
            ble = self._find_ble()
            if ble is None:
                seen = len(list(bluetooth.async_discovered_service_info(self.hass, connectable=True)))
                raise HomeAssistantError(
                    f"Lamp niet gevonden. Home Assistant ziet nu {seen} verbindbare Bluetooth-apparaten. "
                    "Bij 0: Bluetooth-adapter niet actief. Anders: lamp te ver weg of nog verbonden met een andere app."
                )
            last_err: Exception | None = None
            for attempt in range(1, 3):
                try:
                    await self._send_once(ble, commands)
                    return
                except Exception as err:  # noqa: BLE001
                    last_err = err
                    _LOGGER.warning("Poging %d/2 mislukt: %s: %s", attempt, type(err).__name__, err)
                    await asyncio.sleep(5)  # proxy en lamp rustig laten herstellen
            raise HomeAssistantError(f"Lamp aansturen mislukt na 2 pogingen: {last_err}")

    async def _send_once(self, ble, commands: list[tuple[int, bytes]]) -> None:
        # bleak.BleakClient pas nu opvragen: Home Assistant vervangt die door zijn eigen
        # proxy-bewuste klasse. Een klasse die bij het importeren is vastgelegd
        # praat altijd met de lokale BlueZ-adapter en breekt met een proxy.
        client_cls = bleak.BleakClient
        _LOGGER.debug("Verbinden met %s via %s, details=%s", ble.address, client_cls, ble.details)
        client = await establish_connection(client_cls, ble, ble.address, max_attempts=1)
        step = "start"
        try:
            await asyncio.sleep(0.5)  # lamp even de tijd geven na het verbinden
            if _LOGGER.isEnabledFor(logging.DEBUG):
                try:
                    for svc in client.services:
                        for ch in svc.characteristics:
                            _LOGGER.debug("kenmerk %s handle=%s eigenschappen=%s", ch.uuid, ch.handle, ch.properties)
                except Exception as err:  # noqa: BLE001
                    _LOGGER.debug("Kenmerken niet te lezen: %s", err)

            step = "login schrijven (1914)"
            rnd = os.urandom(8)
            await client.write_gatt_char(CH_PAIR, make_pair_packet(rnd), response=True)

            step = "login antwoord lezen (1914)"
            reply = b""
            for _ in range(3):
                reply = bytes(await client.read_gatt_char(CH_PAIR))
                if reply and reply[0] == 0x0D:
                    break
                await asyncio.sleep(0.3)
            if not reply or reply[0] != 0x0D:
                raise HomeAssistantError(f"Inloggen geweigerd (antwoord {reply.hex()})")
            key = make_session_key(rnd, reply[1:9])
            _LOGGER.debug("Ingelogd op %s", ble.address)

            step = "notificaties aanzetten (1911)"
            try:
                await client.write_gatt_char(CH_NOTIFY, b"\x01", response=True)
            except Exception as err:  # noqa: BLE001 - niet nodig om te kunnen sturen
                _LOGGER.debug("Stap %s overgeslagen: %s", step, err)

            step = "commando sturen (1912)"
            mac4 = mac_nonce_bytes(ble.address.upper())
            seq = int.from_bytes(os.urandom(3), "little")
            for i, (opcode, params) in enumerate(commands):
                pkt = make_command_packet(key, mac4, (seq + i) & 0xFFFFFF, 0xFFFF, opcode, params)
                try:
                    await client.write_gatt_char(CH_COMMAND, pkt, response=False)
                except Exception as err:  # noqa: BLE001
                    _LOGGER.debug("Schrijven zonder antwoord mislukt (%s), nu met antwoord", err)
                    await client.write_gatt_char(CH_COMMAND, pkt, response=True)
                await asyncio.sleep(0.3)
            await asyncio.sleep(0.7)
        except HomeAssistantError:
            raise
        except Exception as err:  # noqa: BLE001
            raise HomeAssistantError(f"Stap '{step}' mislukt: {err}") from err
        finally:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass

    async def async_turn_on(self, **kwargs) -> None:
        commands = [(0xD0, bytes([1, 0, 0])), (0xF0 + self._mode, bytes(3))]
        if self._brightness is not None:
            commands.append((0xFA, bytes([self._brightness])))
        await self._send(commands)
        self._attr_is_on = True
        self.async_write_ha_state()

    async def async_turn_off(self, **kwargs) -> None:
        await self._send([(0xD0, bytes([0, 0, 0]))])
        self._attr_is_on = False
        self.async_write_ha_state()
