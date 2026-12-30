# Response

Nothing here runs without the owner's explicit consent to that specific step. Offer steps one at a time, with the exact command, its effect and how to undo it.

## Order

1. **Evidence is safe.** Snapshot or archive exists off the server, with its SHA-256 recorded. If not, stop and explain what will be lost.
2. **Contain.** Prefer the provider's firewall: allow only the owner's address, block outgoing traffic. It is outside the attacker's reach and keeps memory intact. Powering off loses memory. Warn about downtime and about locking the owner out.
3. **Check the reach.** Which secrets were on this server: SSH keys, API tokens, database passwords, cloud credentials, CI tokens? Which other machines trust it? Those need checking too.
4. **Rotate secrets from a different, trusted machine.** Revoke first, then issue new ones. Never type new secrets on the compromised server.
5. **Rebuild.** New server from a clean image, code from the repository, data from a backup older than the earliest confirmed event. Review restored data for web shells and unknown admin accounts.
6. **Close the entry point** before exposing the new server. If the entry point is unknown, say so and close the likely ones.
7. **Watch** the new server and the rotated accounts for some weeks.

## If the owner wants to clean instead

Say plainly: after root access, cleaning is a gamble, since one missed change is enough. If they still choose it, remove persistence before processes (otherwise they come back), record the hash of everything removed, move files to a quarantine directory instead of deleting, then run the collector again and compare.

If the traces are limited to an unprivileged account or one container, with no evidence of escalation, replacing that container or account can be reasonable. State the remaining risk.

## Obligations

If personal data may have been exposed, mention that legal deadlines can apply (72 hours to notify the authority under GDPR) and recommend a lawyer or the data protection contact. For serious loss or a business-critical system, recommend a professional incident response team before anything is changed.
