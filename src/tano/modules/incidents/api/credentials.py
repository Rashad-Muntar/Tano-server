from dataclasses import dataclass, field
from hmac import compare_digest
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from tano.modules.incidents.application.lifecycle import Analyst, AnalystPermission

AnalystId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]


class AnalystEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: AnalystId
    token: SecretStr
    permissions: list[AnalystPermission]

    @field_validator("token")
    @classmethod
    def validate_token(cls, token: SecretStr) -> SecretStr:
        value = token.get_secret_value()
        if not 32 <= len(value) <= 128 or not value.isascii() or not all(
            char.isalnum() or char in "-_" for char in value
        ):
            raise ValueError("Expected a URL-safe analyst token with 32–128 characters")
        return token


class AnalystSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    analysts: Annotated[list[AnalystEntry], Field(min_length=1, max_length=50)]


@dataclass(frozen=True, slots=True)
class AnalystRegistry:
    credentials: tuple[tuple[bytes, Analyst], ...] = field(repr=False)

    @property
    def analyst_ids(self) -> frozenset[str]:
        return frozenset(analyst.id for _, analyst in self.credentials)

    def ids_with_permission(self, permission: AnalystPermission) -> frozenset[str]:
        return frozenset(analyst.id for _, analyst in self.credentials if permission in analyst.permissions)

    def authenticate(self, authorization: list[str]) -> Analyst | None:
        if len(authorization) != 1:
            return None
        scheme, _, token = authorization[0].partition(" ")
        if scheme.lower() != "bearer":
            return None

        candidate = token.encode("utf-8")
        for secret, analyst in self.credentials:
            if compare_digest(candidate, secret):
                return analyst
        return None


def load_analysts(settings_file: str, wazuh_token: bytes | None) -> AnalystRegistry:
    try:
        settings = AnalystSettings.model_validate_json(Path(settings_file).read_bytes())
    except (OSError, ValidationError):
        raise RuntimeError("Could not load the local analyst credentials") from None

    credentials = tuple(
        (entry.token.get_secret_value().encode("ascii"), Analyst(entry.id, frozenset(entry.permissions)))
        for entry in settings.analysts
    )
    registry = AnalystRegistry(credentials)
    if len(registry.analyst_ids) != len(credentials) or len({token for token, _ in credentials}) != len(credentials):
        raise RuntimeError("Analyst IDs and tokens must be unique")
    if wazuh_token and any(compare_digest(wazuh_token, token) for token, _ in credentials):
        raise RuntimeError("Analyst and Wazuh credentials must be separate")

    return registry
