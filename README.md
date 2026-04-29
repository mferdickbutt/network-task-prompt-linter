# Network Task Prompt Contract Linter

A self-contained Python linter that checks draft network-task prompts before issuance. It catches single-artifact violations, verification-type mismatches, private or login-gated evidence URLs, Notion-style evidence, vague deliverables, and proprietary-data leakage risk.

Zero external dependencies. Deterministic output.

## Run it

```bash
python3 linter.py
```

Outputs stable JSON with these top-level fields:

| Field | What it counts |
|-------|---------------|
| `total_task_prompts` | All prompts in the fixture corpus |
| `pass_count` | Prompts that passed every check |
| `fail_count` | Prompts with at least one finding |
| `single_artifact_violation_count` | Prompts requesting multiple deliverables |
| `verification_mismatch_count` | Missing or contradictory verification types |
| `privacy_leak_risk_count` | Proprietary data references, private URLs, login gating |
| `public_url_risk_count` | Notion links, Google Docs, login-gated URLs |
| `unclear_scope_count` | Vague deliverables, ambiguous descriptions, under-tagged |
| `action_counts` | Histogram of all six action labels |
| `prioritized_prompt_fix_queue` | Failed prompts sorted by severity then ID |
| `all_prompt_results` | Full per-prompt breakdown |

## How the checks work

Five independent checks run against each prompt:

1. **Single artifact** — flags prompts requesting more than one deliverable (severity: HIGH)
2. **Verification type** — catches missing verification (`none`) and type/body mismatches like `hash` with URLs or `link` without URLs (HIGH/MEDIUM)
3. **Privacy leak** — detects proprietary data flags, private hostnames (`.internal.`, `.corp.`, RFC 1918 IPs, `localhost`), and login-gated access requirements (CRITICAL/HIGH)
4. **Public URL** — flags Notion URLs, Google Docs links, and URL patterns containing `login`, `signin`, `auth`, `sso`, `oauth` (MEDIUM/HIGH)
5. **Scope clarity** — catches vague deliverable text ("something", "stuff", "thing"), vague description language ("do stuff", "make it work"), and prompts with fewer than 2 scope tags (HIGH/MEDIUM/LOW)

## Action resolution

Each prompt gets one action:

| Action | When it fires |
|--------|--------------|
| `approve` | No findings |
| `reject_prompt` | Any CRITICAL finding |
| `rewrite_verification` | Verification issues (below CRITICAL) |
| `narrow_scope` | Scope issues (below CRITICAL) |
| `remove_private_dependency` | Privacy issues (below CRITICAL) |
| `request_public_artifact` | Multi-artifact or non-public evidence (below CRITICAL) |

The fix queue sorts by descending max severity, then by prompt ID for deterministic ordering.

## Fixture corpus

13 sanitized prompts across four categories: protocol development (3), ecosystem growth (3), distribution (3), infrastructure (4). Some prompts are clean to verify the pass path. Others trigger multiple violations to stress the linter. All URLs and identifiers are placeholders.

## License

MIT
