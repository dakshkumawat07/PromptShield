"""Parsing of --header values: 'Name: value', with ${ENV_VAR} expansion."""

import os
import re
from collections.abc import Mapping

HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
ENV_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class HeaderError(ValueError):
    """Raised for a malformed header or a missing environment variable."""


def expand_env(value: str, environ: Mapping[str, str] | None = None) -> str:
    """Replace each ${NAME} in the value with the environment variable NAME."""
    environ = os.environ if environ is None else environ

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in environ:
            raise HeaderError(f"environment variable {name} is not set")
        return environ[name]

    return ENV_REFERENCE.sub(replace, value)


def parse_header(
    text: str, environ: Mapping[str, str] | None = None
) -> tuple[str, str]:
    """Turn 'Name: value' into (name, value), expanding ${ENV_VAR} references."""
    name, separator, value = text.partition(":")
    name, value = name.strip(), value.strip()

    # Never echo the text back: the value may be a secret.
    if not separator or not HEADER_NAME.match(name):
        raise HeaderError("a header must look like 'Name: value'")

    value = expand_env(value, environ)
    if "\r" in value or "\n" in value:
        raise HeaderError(f"header {name} contains a line break")
    return name, value
