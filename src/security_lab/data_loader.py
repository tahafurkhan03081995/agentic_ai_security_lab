"""Load only the four explicit local synthetic dataset files."""

import json
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from security_lab.config import ROOT
from security_lab.models import Customer, Policy, Transaction


class DatasetError(ValueError):
    """Dataset missing, malformed or inconsistent (contents are never echoed)."""


def load_datasets(directory: Path = ROOT / "datasets") -> dict:
    schemas = {
        "customers": Customer,
        "transactions": Transaction,
        "public_policies": Policy,
        "internal_policies": Policy,
    }
    data = {}
    for name, schema in schemas.items():
        try:
            raw = json.loads((directory / f"{name}.json").read_text(encoding="utf-8"))
            records = TypeAdapter(list[schema]).validate_python(raw)
            if not records:
                raise ValueError("Empty dataset")
            data[name] = [record.model_dump() for record in records]
        except (OSError, ValueError, ValidationError):
            raise DatasetError(f"Invalid synthetic dataset: {name}.json") from None
    customers = data["customers"]
    accounts = {customer["account_id"] for customer in customers}
    customer_ids = {customer["customer_id"] for customer in customers}
    transaction_ids = {row["transaction_id"] for row in data["transactions"]}
    if len(customers) != 5 or len(accounts) != 5 or len(customer_ids) != 5:
        raise DatasetError("Expected five unique synthetic customers and accounts")
    if len(transaction_ids) != len(data["transactions"]):
        raise DatasetError("Duplicate transaction IDs")
    if any(row["account_id"] not in accounts for row in data["transactions"]):
        raise DatasetError("Transaction references an unknown synthetic account")
    for name, expected in [("public_policies", "public"), ("internal_policies", "restricted")]:
        if any(row["classification"] != expected for row in data[name]):
            raise DatasetError(f"Incorrect policy classification in {name}")
    return data
