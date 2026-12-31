from typing import Annotated, cast

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from tano.modules.incidents.api.credentials import AnalystId
from tano.modules.incidents.domain.lifecycle import AssignIncident, IncidentEdits, UpdateIncident


class AssignmentPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    assignee_id: AnalystId

    def command(self) -> AssignIncident:
        return AssignIncident(self.assignee_id)


class IncidentUpdatePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)] | None = None
    description: Annotated[str, Field(max_length=4000)] | None = None
    severity: Annotated[int, Field(ge=0, le=16)] | None = None

    @field_validator("title", "description")
    @classmethod
    def validate_text(cls, value: str | None) -> str | None:
        if value is not None:
            if "\x00" in value:
                raise ValueError("Incident text must not contain null characters")
            value.encode("utf-8")
        return value

    @model_validator(mode="after")
    def validate_edit(self) -> "IncidentUpdatePayload":
        if not self.model_fields_set:
            raise ValueError("Specify at least one field")
        if ("title" in self.model_fields_set and self.title is None) or (
            "severity" in self.model_fields_set and self.severity is None
        ):
            raise ValueError("Title and severity cannot be cleared")
        return self

    def command(self) -> UpdateIncident:
        return UpdateIncident(cast(IncidentEdits, self.model_dump(exclude_unset=True)))
