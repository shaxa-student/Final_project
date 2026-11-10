# Installation

Linux prerequisites: Python 3.12, Node 24, Docker Engine/Compose, Git, libmagic, Pango, DejaVu fonts, C/C++ build tools and util-linux. Dynamic analysis additionally requires working `/dev/kvm` and enough RAM for a 6 GiB sandbox container. The native stack uses PostgreSQL/Redis and local Ollama.

```sh
python3 -m venv .bootstrap
.bootstrap/bin/pip install uv==0.13.1
.bootstrap/bin/uv sync --frozen
npm ci --prefix apps/web
.venv/bin/python scripts/install_android_tools.py
cp .env.example .env  # only on a fresh checkout; set private database credentials
.venv/bin/python -m scripts.update_android_reputation
npm run build --prefix apps/web
sudo docker compose --env-file .env -f infra/compose.yaml up -d --build
```

Quark rules mount read-only into workers. The tool installer pins and verifies SDK/rule archives. See [Android sandbox setup](ANDROID_SANDBOX.md) to install the separate fixed-command host broker and validate a benign APK. App containers never receive the Docker socket. Configure Ollama with `qwen3:4b`; `DOCKER_OLLAMA_BASE_URL` must be reachable privately from Compose.

Compose binds the web/API to localhost ports 3001/8001. Native development uses 3000/8000 and project-owned DB/Redis ports 55432/56379. `make local-up` starts project services; `make local-migrate` applies migrations. `make doctor` checks readiness. Create an account in the browser or bootstrap an administrator; no shared default password exists. Environment secrets are excluded from source control.

For daily catalog updates on the host, run `sudo /usr/bin/python3 scripts/install_android_catalog_timer.py` after the initial import. The catalog volume is read-only in the app containers. Enable `AUTOMATIC_ANDROID_SANDBOX=true` only after validating the sandbox, then restart API/workers. Runtime and AI failures remain visible; installation readiness is not evidence of malware detection accuracy. See [measured assurance](ANDROID_ASSURANCE.md).
