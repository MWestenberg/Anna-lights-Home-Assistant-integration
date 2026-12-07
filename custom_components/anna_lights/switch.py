"""Schakelaar voor Anna Lights: aan = aan + vaste stand (+ dimmer), uit = uit."""
from __future__ import annotations

import voluptuous as vol
from homeassistant.components.switch import PLATFORM_SCHEMA, SwitchEntity
from homeassistant.const import CONF_MAC, CONF_NAME
import homeassistant.helpers.config_validation as cv

from .lamp import AnnaLampBase

CONF_MODE = "mode"
CONF_BRIGHTNESS = "brightness"

PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Optional(CONF_MAC, default=""): cv.string,
        vol.Optional(CONF_NAME, default="Anna Lights"): cv.string,
        vol.Optional(CONF_MODE, default=7): vol.All(vol.Coerce(int), vol.Range(min=0, max=7)),
        vol.Optional(CONF_BRIGHTNESS): vol.All(vol.Coerce(int), vol.Range(min=0, max=100)),
    }
)


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([AnnaLightsSwitch(config[CONF_NAME], config[CONF_MAC].upper(),
                                         config[CONF_MODE], config.get(CONF_BRIGHTNESS))])


class AnnaLightsSwitch(AnnaLampBase, SwitchEntity):
    _attr_assumed_state = False

    def __init__(self, name: str, mac: str, mode: int, brightness: int | None = None) -> None:
        self._init_lamp(name, mac, mode)
        self._attr_is_on = False
        self._brightness = brightness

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
