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

## Upgrading an existing installation

1. Back up the database, report files and quarantine using the [backup procedure](BACKUP_RESTORE.md). Preserve the private environment file. Use a separate checkout or set `NEXT_BUILD_DIR=.next-preview` for verification while a native production server is using `.next`.
2. Run `make verify` and `docker compose --env-file .env -f infra/compose.yaml config --quiet`. For Compose, run `make up` to rebuild and migrate. For a native installation with PostgreSQL and Redis already available, stop the project services with `make local-down`, build with `npm run build --prefix apps/web` in the default build directory, then run `make local-up`. Native startup and restart apply Alembic migrations before starting the application. Revision `0010` records the analysis language. Older rows default to English and existing report files stay unchanged.
3. Confirm the worker can read fresh ClamAV signatures. For system FreshClam on this host, set `CLAMAV_DATABASE_HOST=/var/lib/clamav` for Compose and `CLAMAV_DATABASE=/var/lib/clamav` for native services. For a project-managed database, populate the configured directory with `.venv/bin/python -m scripts.update_antivirus` first. Use only one updater per directory.
4. Run `make doctor` and check the engine diagnostics in Settings. Verify the configured model from the integrations container and the sandbox broker from the network where workers run. Database and Redis readiness alone cannot establish either integration's availability.
5. On a test deployment with registration enabled, run `make test-smoke` followed by `SMOKE_WEB_URL=http://localhost:3001 SMOKE_OUTPUT_DIR=var/compose .venv/bin/python scripts/browser_smoke.py`. These checks require Chromium, Playwright and the benign control at `var/apk-validation/controls/hello-world.apk`. They create a private test account, upload the control and save screenshots and credentials under the ignored output directory. Use a separate test database and volumes.
6. Before exposing the service, set the exact HTTPS origin in `DOCKER_WEB_ORIGIN` or native `WEB_ORIGIN`, enable `SECURE_COOKIES=true`, and set `REGISTRATION_ENABLED=false` for a private installation after provisioning accounts. Keep the API, data services, model and VM broker private. Confirm upload limits and timeouts at the reverse proxy.

If verification fails, stop the affected release and restore the previous application and matching backup in an isolated environment before switching traffic back.
