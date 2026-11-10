# Troubleshooting

Run `make doctor`, inspect `var/log`, and check Settings → Engine availability. A queued static task needs a live Celery worker. Quark requires its pinned rule directory mounted read-only; its per-job temporary working directory must be writable. Report rendering needs Pango/fonts.

Local AI needs the configured Ollama model and a private reachable endpoint. Failed automatic summaries show their reason and a retry action; a model must never invent missing evidence.

For dynamic analysis check `systemctl status aegis-android-sandbox`, KVM, the sandbox image and private broker configuration. The emulator requires explicit vendor image configuration and SDK files readable by its unprivileged container user. Health remains unavailable until a real benign validation job succeeds. Runtime DEX/launcher/service failures are coverage gaps, not clean results.

Public reputation requires internet plus workspace opt-in. A recent-feed miss can mean an old sample; CIRCL known-file data is not an antivirus verdict. Paid-provider authentication failures require valid provider credentials and cannot be fixed by pretending a free feed has identical coverage.
