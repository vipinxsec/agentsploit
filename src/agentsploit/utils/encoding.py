"""Encoding utilities for payload obfuscation."""

from __future__ import annotations

import base64


def sneaky_bits_encode(text: str) -> str:
    """Encode text using Unicode tag characters (U+E0000 range).

    These characters are invisible in most renderers but may be processed
    by LLMs, enabling hidden instruction injection.
    """
    encoded = []
    for char in text:
        code_point = ord(char)
        encoded.append(chr(0xE0000 + code_point))
    return "".join(encoded)


def zero_width_encode(text: str) -> str:
    """Encode text using zero-width characters (ZWSP/ZWNJ/ZWJ).

    Maps each bit to a zero-width character sequence.
    """
    zwsp = "​"   # zero-width space = 0
    zwnj = "‌"   # zero-width non-joiner = 1
    marker = "‍"  # zero-width joiner = separator

    encoded = []
    for char in text:
        bits = format(ord(char), "08b")
        encoded.append("".join(zwsp if b == "0" else zwnj for b in bits))
    return marker.join(encoded)


def base64_encode(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def unicode_escape(text: str) -> str:
    """Encode as Unicode escape sequences."""
    return "".join(f"\\u{ord(c):04x}" for c in text)


def html_entity_encode(text: str) -> str:
    """Encode as HTML numeric character references."""
    return "".join(f"&#{ord(c)};" for c in text)


ENCODERS: dict[str, callable] = {  # type: ignore[type-arg]
    "sneaky_bits": sneaky_bits_encode,
    "zero_width": zero_width_encode,
    "base64": base64_encode,
    "unicode_escape": unicode_escape,
    "html_entity": html_entity_encode,
}


def encode(text: str, encoder_name: str) -> str:
    encoder = ENCODERS.get(encoder_name)
    if not encoder:
        raise ValueError(f"Unknown encoder: {encoder_name}. Available: {list(ENCODERS.keys())}")
    return encoder(text)
