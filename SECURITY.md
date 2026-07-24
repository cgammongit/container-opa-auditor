# Security policy

Do not submit real credentials, proprietary images, customer telemetry, or
unredacted production reports in public issues.

Report a suspected vulnerability privately through GitHub's security-advisory
feature. Include the affected version, reproduction steps, impact, and a
suggested mitigation when possible.

The scanner requires Docker socket access, which is highly privileged. Run it
only on trusted hosts, never expose that socket over an unauthenticated network,
and review the project before production use.
