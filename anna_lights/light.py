"""Lamp-entiteit voor Anna Lights: aan/uit en een helderheidsschuif (dimmer, opcode 0xFA)."""
from __future__ import annotations

import voluptuous as vol
from homeassistant.components.light import (ATTR_BRIGHTNESS, PLATFORM_SCHEMA,
                                            ColorMode, LightEntity)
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
        # Beginhelderheid in procent (0-100); daarna stel je hem in met de schuif.
        vol.Optional(CONF_BRIGHTNESS, default=50): vol.All(vol.Coerce(int), vol.Range(min=1, max=100)),
    }
)


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([AnnaLightsLight(config[CONF_NAME], config[CONF_MAC].upper(),
                                        config[CONF_MODE], config[CONF_BRIGHTNESS])])


class AnnaLightsLight(AnnaLampBase, LightEntity):
    _attr_color_mode = ColorMode.BRIGHTNESS
    _attr_supported_color_modes = {ColorMode.BRIGHTNESS}

    def __init__(self, name: str, mac: str, mode: int, brightness_pct: int) -> None:
        self._init_lamp(name, mac, mode)
        self._attr_is_on = False
        self._attr_brightness = max(1, round(brightness_pct * 255 / 100))

    @staticmethod
    def _to_percent(brightness: int) -> int:
        return max(1, min(100, round(brightness * 100 / 255)))

    async def async_turn_on(self, **kwargs) -> None:
        was_on = self._attr_is_on
        if ATTR_BRIGHTNESS in kwargs:
            self._attr_brightness = kwargs[ATTR_BRIGHTNESS]
        pct = self._to_percent(self._attr_brightness)
        if was_on and ATTR_BRIGHTNESS in kwargs:
            commands = [(0xFA, bytes([pct]))]  # alleen de dimmer verstellen
        else:
            commands = [(0xD0, bytes([1, 0, 0])), (0xF0 + self._mode, bytes(3)), (0xFA, bytes([pct]))]
        await self._send(commands)
        self._attr_is_on = True
        self.async_write_ha_state()

    async def async_turn_off(self, **kwargs) -> None:
        await self._send([(0xD0, bytes([0, 0, 0]))])
        self._attr_is_on = False
        self.async_write_ha_state()
