# Contributing

False alarms and missed traces help most. You do not need to write code: an issue with the masked finding line and the innocent explanation is enough.

## Before you post

- Remove IP addresses, host names, user names and container names. The mask hides secrets, not identities.
- Never attach live malware, an evidence archive or an unmasked log.
- Found a way to run code through the collector, forge its output or get a secret past the mask? Use [SECURITY.md](SECURITY.md) instead of a public issue.

## Changing the collector

`skills/wasihacked/scripts/collect.sh` runs as root on servers that may be hostile. Four rules follow from that:

1. **Read only.** Nothing is written, installed, started or stopped on the server.
2. **Never evaluate server data.** Bash arithmetic runs `$(...)` found inside its operands, so check that a value is numeric first. Do not `source` files from the host.
3. **One record per line.** Text from the server goes through `finding`, `event` or `show`, and stays in the last field.
4. **No dependencies.** Bash 5 and the tools of a basic Debian or Ubuntu system.

## Adding a check

1. Add a harmless imitation to `tests/lab/plant.sh` or `start.sh`. Use a renamed `sleep` or `true`, never real malicious code.
2. If something normal looks similar, add it to `tests/lab/common.sh`. The clean lab must stay free of HIGH and MEDIUM findings.
3. Add the expected line to `tests/run.sh`.
4. Describe the code in `skills/wasihacked/references/findings.md`: the innocent explanation, and what settles it.

## Running the tests

```bash
bash tests/run.sh                        # everything, needs Docker, Node.js and Python 3
bash tests/run.sh lint clean:debian:12   # selected scenarios
```

## Release

1. Set the same version in `package.json`, `.claude-plugin/plugin.json` and `collect.sh`, and describe it in `CHANGELOG.md`.
2. Publish a GitHub release with the tag `vX.Y.Z`. The `publish` workflow runs the tests and publishes to npm.

Contributions are accepted under the [MIT License](LICENSE).
