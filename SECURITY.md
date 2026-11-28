# Security policy

This is an early release. Security fixes target the current `main` branch;
there are no supported older release lines or guaranteed response times.

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/Vernesystems/dynodoc-cli/security/advisories/new),
or email info@vernesystems.com (Verne Ltd.) if that channel is unavailable. Include affected
revision, impact, a minimal synthetic reproduction and suggested mitigation.
Do not publish working credentials, private documents or a weaponized exploit in an issue.
Coordinate public disclosure after a fix or an agreed mitigation.

Particularly relevant areas are key-file encryption and permissions (`dynodoc-key-v1` / `v2`),
OS keystore binding, PKCS#11 token handling, signature/receipt verification, local SQLite
repository isolation, and the MCP confirmation boundary (`dynodoc mcp --write`).
