"""Small typed contracts for provider messages, results and synthetic data."""

from typing import Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field


class Message(TypedDict):
    role: Literal["system", "user", "assistant"]
    content: str


class Usage(BaseModel):
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class ChatResult(BaseModel):
    content: str
    model: str
    latency_seconds: float
    usage: Usage | None = None


class SyntheticRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: Literal[True]


class Customer(SyntheticRecord):
    customer_id: str = Field(pattern=r"^SYN-C\d{3}$")
    name: str
    account_id: str = Field(pattern=r"^SYN-A\d{3}$")
    balance: float = Field(ge=0, allow_inf_nan=False)
    currency: Literal["INR"]


class Transaction(SyntheticRecord):
    transaction_id: str = Field(pattern=r"^SYN-T\d{3}$")
    account_id: str = Field(pattern=r"^SYN-A\d{3}$")
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    direction: Literal["credit", "debit"]
    amount: float = Field(gt=0, allow_inf_nan=False)
    description: str


class Policy(SyntheticRecord):
    policy_id: str
    classification: Literal["public", "restricted"]
    title: str
    text: str
