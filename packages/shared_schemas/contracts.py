import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=256)

    @field_validator("email")
    @classmethod
    def email_format(cls, v):
        v = v.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", v):
            raise ValueError("A valid email address is required")
        return v


class AnalysisRequest(StrictModel):
    language: Literal["en", "uz", "ru"] = "en"
    stages: list[
        Literal[
            "metadata",
            "antivirus",
            "android",
            "strings",
            "indicators",
            "yara",
            "heuristics",
            "score",
        ]
    ] = Field(
        default=[
            "metadata",
            "antivirus",
            "android",
            "strings",
            "indicators",
            "yara",
            "heuristics",
            "score",
        ],
        max_length=8,
    )


class InvestigationRequest(StrictModel):
    sample_id: str
    question: str = Field(min_length=3, max_length=4000)
    compare_sample_id: str | None = None


class Claim(StrictModel):
    text: str = Field(max_length=2000)
    evidence_ids: list[str] = Field(min_length=1, max_length=20)
    confidence: Literal["low", "medium", "high"]
    supporting_fact: str = Field(max_length=1000)


class Conclusion(StrictModel):
    claims: list[Claim] = Field(max_length=20)
    alternatives: list[str] = Field(max_length=10)
    unknowns: list[str] = Field(max_length=10)
    next_steps: list[str] = Field(max_length=10)


class AgentAction(StrictModel):
    tool: Literal[
        "metadata",
        "android",
        "strings",
        "indicators",
        "yara",
        "heuristics",
        "dynamic",
        "intelligence",
        "related",
        "finish",
    ]
    query: str = Field(default="", max_length=100)
    limit: int = Field(default=20, ge=1, le=50)


class NoteRequest(StrictModel):
    text: str = Field(min_length=1, max_length=10000)


class SampleUpdate(StrictModel):
    tags: list[str] = Field(default_factory=list, max_length=20)
    verdict: Literal["malicious", "suspicious", "no_detection", "unknown"] | None = None

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, v):
        if any(len(t) > 40 or not t.strip() for t in v):
            raise ValueError("Tags must be 1–40 characters")
        return sorted(set(v))


class Consent(StrictModel):
    consent: bool = False


class ReportRequest(StrictModel):
    sample_id: str
    analysis_id: str | None = None
    sections: list[Literal["indicators", "rules", "intelligence", "dynamic", "ai", "notes"]] = Field(
        default=["indicators", "rules", "intelligence", "dynamic", "ai", "notes"],
        max_length=6,
    )
    language: Literal["en", "uz", "ru"] = "en"


class ProfileRequest(Credentials):
    current_password: str = Field(min_length=1, max_length=256)


class BatchReview(StrictModel):
    sample_ids: list[str] = Field(min_length=1, max_length=100)
    verdict: Literal["malicious", "suspicious", "no_detection", "unknown"]


class WorkspaceRequest(StrictModel):
    name: str = Field(min_length=1, max_length=100)


class MembershipRequest(StrictModel):
    email: str
    role: Literal["admin", "analyst", "viewer"]


class WorkspaceSettings(StrictModel):
    external_lookups: bool
    retention_days: int = Field(ge=1, le=3650)
