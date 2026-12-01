---
id: 000-short-name            # file name without .md; also names the progress log
title: One line that says what will exist when this is done
verify: ./scripts/verify.sh   # command that exits 0 only when every acceptance criterion passes
max_iterations: 15            # the Ralph loop stops here even if verify still fails
---

# Work order: <title>

## Goal
Two or three sentences: what to build and why. Name the interview question it proves
(link the file in interview-bank/), and the one or two numbers you want to quote.

## Context
- Where the code lives, what already exists, what must not change.
- Links to the design (question file, prototype proposal).

## Requirements (fixed spec)
List the components and choices that are NOT up for debate, so the loop does not
"improve" them away. Example:
- Language / framework:
- Datastores / messaging:
- Interfaces (APIs, topics, schemas):
- Observability (metric names, dashboard panels):
- Constraints: free tools only, runs with `docker compose up`, ports on 127.0.0.1, secrets in .env

## Acceptance criteria
Each one must be checkable by the verify command. Write them as measurable facts.
1. `docker compose up -d --wait` succeeds from a clean checkout
2. <throughput / latency / correctness number> sustained for <duration>
3. <failure-mode behaviour>, e.g. "stopping X for 60 s loses no data"
4. Unit tests pass

## Tasks
Ordered, small, each one finishable in one loop iteration. The loop ticks them off.
- [ ] Task 1
- [ ] Task 2
- [ ] Write/extend the verify command so it checks every acceptance criterion
- [ ] Record measured numbers in RESULTS.md

## Out of scope
Things the loop must not do (cloud resources, paid APIs, rewriting unrelated code).

## Notes for the loop
Gotchas you already know about (rate limits, ports in use, Windows line endings, ...).
