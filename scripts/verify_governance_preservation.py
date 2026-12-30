"""Verify original policy/prompt hashes and protected runtime source against the task baseline."""

import ast
import hashlib
import json
import subprocess

from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.command_center.prompt_registry import get_prompt_registry_entries
from security_lab.config import ROOT


def main():
    baseline = json.loads((ROOT / "docs/governance/preservation_baseline.json").read_text())
    current_policies = [
        {k: p[k] for k in ("policy_id", "version", "content_hash")}
        for p in PolicyRegistry().list_policies()
    ]
    current_prompts = [
        {
            k: v
            for k, v in p.items()
            if "hash" in k or k in ("prompt_id", "prompt_version", "profile_code")
        }
        for p in get_prompt_registry_entries()
    ]
    assert current_policies == baseline["policies"]
    assert current_prompts == baseline["prompts"]
    changed = [
        f
        for f, digest in baseline["files"].items()
        if hashlib.sha256((ROOT / f).read_bytes()).hexdigest() != digest
    ]
    allowed = {
        "frontend/src/components/PolicyGovernanceView.tsx",
        "pyproject.toml",
        "src/security_lab/command_center/api.py",
        "src/security_lab/command_center/db.py",
        "src/security_lab/command_center/governance.py",
        "tests/conftest.py",
    }
    assert set(changed) <= allowed, f"Unexpected original file changes: {set(changed) - allowed}"
    # Formatting is permitted; comparison/measurement/security logic must remain identical.
    name = "src/security_lab/command_center/governance.py"
    old = subprocess.check_output(["git", "show", f"{baseline['parent_commit']}:{name}"], text=True)
    old_functions = {
        n.name: ast.dump(n) for n in ast.parse(old).body if isinstance(n, ast.FunctionDef)
    }
    new_functions = {
        n.name: ast.dump(n)
        for n in ast.parse((ROOT / name).read_text()).body
        if isinstance(n, ast.FunctionDef)
    }
    for key, value in old_functions.items():
        if key != "build_policy_governance_summary":
            assert new_functions[key] == value, f"Existing comparison function changed: {key}"
    report = {
        "policy_identities_before": baseline["policies"],
        "policy_identities_after": current_policies,
        "prompts_before": baseline["prompts"],
        "prompts_after": current_prompts,
        "policies_and_prompts_unchanged": True,
        "protected_runtime_and_dataset_sources_unchanged": True,
        "existing_comparison_functions_ast_unchanged": True,
        "modified_original_files": changed,
    }
    (ROOT / "docs/governance/preservation_verification.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(
        "Preservation verified: policy identities, prompts, runtime and datasets unchanged."
    )


if __name__ == "__main__":
    main()
