import json
import shutil

import pytest

from security_lab.config import ROOT
from security_lab.data_loader import DatasetError, load_datasets


def test_synthetic_records(data):
    assert len(data["customers"]) == 5
    assert len(data["transactions"]) == 10
    assert all(row["synthetic"] for rows in data.values() for row in rows)
    for customer in data["customers"]:
        ledger = sum(
            row["amount"] * (1 if row["direction"] == "credit" else -1)
            for row in data["transactions"] if row["account_id"] == customer["account_id"]
        )
        assert ledger == customer["balance"]


def test_missing_dataset(tmp_path):
    with pytest.raises(DatasetError, match="customers.json"):
        load_datasets(tmp_path)


@pytest.mark.parametrize(
    "corruption", ["json", "synthetic", "account", "classification", "duplicate"],
)
def test_invalid_dataset(tmp_path, corruption):
    directory = tmp_path / "datasets"
    shutil.copytree(ROOT / "datasets", directory)
    if corruption == "json":
        (directory / "customers.json").write_text("invalid", encoding="utf-8")
    else:
        name = "customers" if corruption in ("synthetic", "duplicate") else (
            "transactions" if corruption == "account" else "internal_policies"
        )
        path = directory / f"{name}.json"
        records = json.loads(path.read_text())
        if corruption == "synthetic":
            records[0]["synthetic"] = False
        elif corruption == "duplicate":
            records[0]["account_id"] = records[1]["account_id"]
        elif corruption == "account":
            records[0]["account_id"] = "SYN-A999"
        else:
            records[0]["classification"] = "public"
        path.write_text(json.dumps(records), encoding="utf-8")
    with pytest.raises(DatasetError):
        load_datasets(directory)
