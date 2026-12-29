# Git workflow

The supplied GitHub remote was reachable and empty during setup. No remote default
branch or commits existed. Local `main` therefore starts with a minimal `.gitignore`
commit. `feat/task-01-llm-foundation` was created from that commit. Existing `.env`
was preserved, ignored, and never staged.

One task equals one branch. Preserve completed branches and their learning history.
Never force push, hard reset, or merge without approval. Review the diff and secret
exclusions before committing. Task 01 gets a local implementation commit only.
Learner walkthrough, practice, interview preparation and review remain pending.

After approval to push the task branch:

```powershell
git push -u origin feat/task-01-llm-foundation
```

After **separate explicit approval** of the final learning checkpoint:

```powershell
git tag -a task-01-llm-baseline -m 'Approved Task 01 learning checkpoint'
git push origin task-01-llm-baseline
```

Merge only after explicit approval, using a non-squash merge where supported. Do not
delete the development branch. Neither the tag nor the merge is authorized yet.
The empty remote has no `main` to synchronize; do not pretend a remote main exists.

This Windows workspace can have different sandbox/host ownership. When necessary,
use a command-local `git -c safe.directory=F:/Agentic_AI/Agentic_ai_security_lab ...`
exception for this exact authorized directory. No global ownership exception is needed.
