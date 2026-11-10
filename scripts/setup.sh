#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v uv >/dev/null && [[ ! -x .bootstrap/bin/uv ]]; then
  python3 -m venv .bootstrap
  .bootstrap/bin/pip install uv==0.13.1
fi
AEGIS_UV=$(command -v uv || realpath .bootstrap/bin/uv)
"$AEGIS_UV" python install 3.12
"$AEGIS_UV" sync --frozen
mkdir -p var/log var/run var/tools var/tools/clamav
.venv/bin/python scripts/install_android_tools.py
if [[ ! -f .env ]]; then
  cp .env.example .env
  .venv/bin/python - <<'PY'
from pathlib import Path
import secrets
p=Path('.env');p.write_text(p.read_text().replace('CHANGE_ME',secrets.token_hex(24)));p.chmod(0o600)
PY
fi
npm ci --prefix apps/web
npm run build --prefix apps/web
if docker info >/dev/null 2>&1; then
  docker compose --env-file .env -f infra/compose.yaml up -d --build
else
  sudo docker compose --env-file .env -f infra/compose.yaml up -d --build
fi
