## Context store (`ctx`)

Store a finding the moment it lands, before the next step starts, with one command: `ctx add` and one flag:

- `-r` for an experiment that ruled its hypothesis out
- `-c` for an experiment that confirmed its hypothesis
- `-d` for a decision by the user, in the user's words
- `-m` for a manual change to a live system
- `-f` for a fact about how a system behaves or where something lives
- no flag for an inconclusive experiment

Write one or two sentences per row: state the symptom or hypothesis first, then the host and what was run, then the result. Record one verdict per row: a diagnosis that closes three hypotheses writes three `-r` rows.

The ticket ID comes from the git branch or directory name; pass `-t PROJ-123` to set it explicitly, or `-g` when the fact belongs to no ticket. Store only what a later session could not get back from the code, the PR, or the ticket without repeating work. Never log progress updates, PR head SHAs, or review summaries.

Before running commands on a live system, read `ctx brief <ticket>` and `ctx brief <host>`. Use `ctx q <words>` to search across all tickets, and `ctx show <id>` to print a row in full. Never rerun a ruled-out experiment unless a new fact reopens it, and name that fact. When a row turns out wrong or gets reversed, run `ctx retract <id> <reason>`.
