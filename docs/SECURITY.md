# Security model

APKs are hostile data. Static parsers never intentionally execute submitted code. Dynamic execution occurs only inside a disposable Android VM, inside a restricted container. See [sandbox containment](ANDROID_SANDBOX.md).

Controls include Argon2id authentication, expiring HttpOnly sessions, CSRF, workspace-scoped object access, roles, request/job limits, private non-executable quarantine, streaming size/hash validation and bounded archive expansion. Static subprocesses have CPU/memory/output/time limits. Compose workers use read-only roots, dropped capabilities and no Docker socket. Native developer processes share the developer account; process limits are not an OS security boundary.

Provider requests use fixed endpoints and never upload APKs. Extracted URLs are not contacted. AI receives untrusted sample evidence through bounded read-only tools; conclusions cite stored evidence. React/Jinja escaping and disabled report resource fetching prevent embedded sample content from becoming active report content.

Scores are not calibrated probabilities. Capabilities can be dual-use, parsers can fail, protected/native payloads can remain opaque, and short emulator runs cannot establish safety. No security certification or universal bypass resistance is claimed. Production deployment still needs external review, TLS/secure cookies, access restrictions, monitored updates and storage protection.
