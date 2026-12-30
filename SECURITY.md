# Security

The collector runs as root on servers that may be hostile, so these count as vulnerabilities:

- data from the server (file, process, user or container names, logs, files) being executed or evaluated;
- the collector changing the server;
- untrusted data forging `FINDING`, `TIMELINE` or `COVERAGE` lines;
- a common secret format passing through the mask.

Please report them through a private GitHub security advisory on this repository, not a public issue. A small reproduction in the style of `tests/run.sh` helps most.
