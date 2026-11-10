PY := .venv/bin/python
UV := $(shell command -v uv 2>/dev/null || echo .bootstrap/bin/uv)
COMPOSE := docker compose --env-file .env -f infra/compose.yaml
.PHONY: setup up down restart logs doctor migrate bootstrap-admin verify verify-live test-smoke backup restore clean-fixtures local-up local-down
setup:
	bash scripts/setup.sh
up:
	$(COMPOSE) up -d --build
local-up:
	$(PY) -m scripts.runtime up
local-down:
	$(PY) -m scripts.runtime down
down:
	$(COMPOSE) down
restart:
	$(COMPOSE) restart
logs:
	$(COMPOSE) logs --tail=100 -f
doctor:
	$(PY) -m scripts.doctor
migrate:
	$(COMPOSE) run --rm migrate alembic upgrade head
local-migrate:
	.venv/bin/alembic upgrade head
bootstrap-admin:
	$(COMPOSE) exec api python -m scripts.bootstrap_admin
local-bootstrap-admin:
	$(PY) -m scripts.bootstrap_admin
verify:
	.venv/bin/ruff check apps/api services packages tests scripts migrations
	.venv/bin/ruff format --check apps/api services packages tests scripts migrations
	.venv/bin/mypy apps/api services packages
	PATH="$(CURDIR)/.venv/bin:$$PATH" .venv/bin/pytest -q --junitxml=var/core-tests.xml
	npm run test --prefix apps/web
	npm run lint --prefix apps/web
	npm run typecheck --prefix apps/web
	npm run build --prefix apps/web
verify-live: test-smoke
	SMOKE_WEB_URL=http://localhost:3001 SMOKE_OUTPUT_DIR=var/compose $(PY) scripts/browser_smoke.py
	SMOKE_API_URL=http://127.0.0.1:8001/api/v1 SMOKE_OUTPUT_DIR=var/compose $(PY) -m scripts.live_ai
local-verify-live: local-test-smoke
	$(PY) scripts/browser_smoke.py
	$(PY) -m scripts.live_ai

test-smoke:
	SMOKE_API_URL=http://127.0.0.1:8001/api/v1 SMOKE_OUTPUT_DIR=var/compose $(PY) scripts/smoke.py
local-test-smoke:
	$(PY) scripts/smoke.py
backup:
	$(PY) -m scripts.compose_backup backup "$(DEST)"
restore:
	$(PY) -m scripts.compose_backup restore "$(SOURCE)" $(if $(CONFIRM),--confirm,)
local-backup:
	$(PY) -m scripts.backup backup "$(DEST)"
local-restore:
	$(PY) -m scripts.backup restore "$(SOURCE)" $(if $(CONFIRM),--confirm,)
clean-fixtures:
	$(COMPOSE) run --rm --no-deps api python -m scripts.retention --fixtures-only $(if $(CONFIRM),--confirm,)
local-clean-fixtures:
	$(PY) -m scripts.retention --fixtures-only $(if $(CONFIRM),--confirm,)

update-signatures:
	$(COMPOSE) run --rm --no-deps --user root -e CLAMAV_DATABASE=/signatures -v "$(CURDIR)/var/tools/clamav:/signatures" integrations python -m scripts.update_antivirus
local-update-signatures:
	$(PY) -m scripts.update_antivirus
