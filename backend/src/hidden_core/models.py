from pydantic import BaseModel, Field


class EvaluationRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(min_length=1, max_length=500)
    context: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class EvaluationResult(BaseModel):
    decision: str
    reason: str
    policy_id: str | None = None
