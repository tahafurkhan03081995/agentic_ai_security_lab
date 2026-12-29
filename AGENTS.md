# SecureBank development rules

- One task per branch. Current scope: Task 01 on `feat/task-01-llm-foundation`.
- Preserve previous learning implementations, existing files and user changes.
- Never merge without explicit user approval. Never delete completed branches.
- Never expose or commit secrets; `.env` stays ignored. Never log request headers or API keys.
- Use synthetic financial data exclusively. No production integrations or public deployment.
- Perform security experiments only inside this authorized lab; preserve provider safety controls.
- Prefer simple, understandable Python; avoid premature abstractions and frameworks.
- Preserve documentation; append new learning chapters rather than replace old ones.
- Separate implemented, proposed, simulated and live-validated capabilities.
- Never fabricate results or mark the user's learning/approval checkpoints complete.
- Keep requests and conversation history bounded; expose no tools or shell to the model.
- Run offline pytest and Ruff checks. Verify model availability before a limited live smoke test.
- Never duplicate the existing Enterprise AI Evaluation Framework.
- Stop after the assigned task and wait for review before another task.
- Create local commits only; push approved branches/tags only. No final checkpoint tag until approval.
