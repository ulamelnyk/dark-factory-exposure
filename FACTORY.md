# Dark Factory Architecture

## Seats & Roles

The factory runs as three distinct Band Desktop seats on **Codex** (`gpt-6-luna`), each governed by a generic mandate in `mandates/`:

1. **Plan Author** (`mandates/plan-author.md`) — Breaks the job into sequential stages, defines acceptance criteria, keeps later specs closed until the previous stage passes review, and sends full task handoffs. Does not write code or run tests.
2. **Code Author** (`mandates/code-author.md`) — Implements one stage at a time, writes code and tests, builds the container, and commits changes before handing off with exact commands and exit statuses.
3. **Code Reviewer** (`mandates/code-reviewer.md`) — Derives an independent black-box checklist from the stage spec before inspecting code, verifies that earlier stages remain unchanged, and runs the isolated harness against the exact committed revision.

## Design Choices

- **Strict stage isolation:** Only one stage spec is opened at a time. Previous stage folders (`stage-1/` through `stage-3/`) are frozen once verified so each folder genuinely represents incremental delivery.
- **Full-context handoffs:** Every delegated message includes the complete task and stage spec rather than referencing a message ID.
- **Independent isolated verification:** Every stage is verified by `Code Reviewer` using `python -m harness run --track exposure --repo /Users/ulianamelnyk/band-work/result --stage N --mode isolated`.
- **Generic mandates:** Mandates describe only the factory workflow (`## Owns`, `## Picks up work`, `## Passes work on`, `## Says no when`) and contain no track-specific endpoints, fields, or error codes.

## Failure Handling

- If a handoff lacks reproducible commands, changed file paths, or an exact commit SHA, `Code Reviewer` rejects it and returns it to `Code Author`.
- If any isolated harness check fails, `Code Reviewer` sends the reproducible failure output back to `Code Author` without editing application code itself.
- `Plan Author` only opens the next stage after `Code Reviewer` posts an independent pass confirmation.

## Measured Cost & Delivery

- **Model / Harness:** `gpt-6-luna` via Codex (`Harness: Codex`)
- **Output tokens:** 193,698 output tokens across 6 counted sessions (see `usage.json`)
- **Final results (isolated harness):**
  - Stage 1: `8/8`
  - Stage 2: `12/12`
  - Stage 3: `6/6`
  - Stage 4: `6/6`
  - Final commit: `dbd924538d7e44b70fcb341e16e347a5117f3569`
