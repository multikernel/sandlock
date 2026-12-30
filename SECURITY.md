# Security Policy

## Supported Versions

| Version        | Supported          |
| -------------- | ------------------ |
| Latest release | :white_check_mark: |
| Older releases | :x:                |

## What Is A Vulnerability?

Sandlock treats the sandboxed process, and everything it runs, as untrusted.
The host, the user who starts the sandbox, the policy, and any callbacks or
handlers the policy installs are trusted.

A vulnerability is the sandboxed process being able to do something that its
policy states it should not be able to do. For example:

- Escaping the sandbox, or bypassing a filesystem, network, HTTP, or syscall
  rule.
- Corrupting the memory of the supervisor, or making it act on the process's
  behalf beyond the policy.
- Reading credentials or host data that the policy withholds.
- Exceeding a resource limit that the policy sets.

The following are not vulnerabilities in Sandlock:

- Access that the policy grants, or a limit that the policy leaves unset.
- The effects of a protection that was disabled or allowed to degrade. See
  [Protection opt-out](docs/sandbox-reference.md#protection-opt-out).
- Bugs in the Linux kernel itself, which the sandbox shares with the host.
  Report those to the kernel developers.

If in doubt, report it privately.

## Reporting a Vulnerability

To report security issues, use the GitHub Security Advisories (GHSA) form at
https://github.com/multikernel/sandlock/security/advisories/new.

Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

The maintainers will try to triage the report and make the first response within
7 days. Releasing a fix may take a longer time, and may need further assistance
from the reporter.
