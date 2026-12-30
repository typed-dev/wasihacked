# Report template

```markdown
# Was HOST hacked?

**Verdict: COMPROMISED | SUSPICIOUS | NO SIGNS FOUND** (confidence: high | medium | low)

One or two plain sentences: what happened, or what is still unknown.

## Evidence
| # | What | Source | Status |
|---|---|---|---|
| 1 | ... | file, log or /proc entry, with time | confirmed / open |

## Timeline (UTC)
| Time | Event | Source |
|---|---|---|

Mark inferred links between events as inferred.

## Checked and explained
Findings that turned out to be normal, and why.

## Please confirm
Keys, users, login addresses, services and containers only the owner can recognise.

## What this could not see
Partial or skipped coverage, tools that may lie, missing logs, evidence not preserved.

## Next steps
Suggestions only, nothing has been changed on the server.
```

For NO SIGNS FOUND, include this sentence, translated if needed: "This does not prove the server is clean: tools on a compromised host can be made to lie."
