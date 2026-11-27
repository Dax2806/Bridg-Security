from pydantic import BaseModel, Field, ConfigDict, HttpUrl
from typing import Literal
from uuid import UUID


class TargetCreate(BaseModel):
    organization_id: UUID
    name: str = Field(min_length=2, max_length=100)
    base_url: HttpUrl
    environment: Literal["production", "staging", "development"]
    description: str | None = Field(default=None, max_length=500)
    authorization_confirmed: Literal[True]

    model_config = ConfigDict(extra="forbid")


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    environment: Literal["production", "staging", "development"] | None = None
    status: Literal["pending", "active", "paused", "archived"] | None = None

    model_config = ConfigDict(extra="forbid")
