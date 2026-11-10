FROM python:3.12-slim
COPY --from=eclipse-temurin:25-jdk /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy PATH=/app/.venv/bin:$PATH
ENV PATH=/opt/java/openjdk/bin:$PATH
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get update && apt-get install -y --no-install-recommends libmagic1 libgomp1 libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core util-linux ca-certificates build-essential clamav clamav-freshclam && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.13.1 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY apps/api apps/api
COPY apps/__init__.py apps/__init__.py
COPY services services
COPY scripts scripts
COPY packages packages
COPY rules rules
COPY migrations migrations
COPY alembic.ini LICENSE NOTICE.md ./
RUN useradd -m -u 10001 aegis && mkdir -p /data/quarantine /data/reports /home/aegis/.quark-engine && chown -R aegis:aegis /data
USER aegis
CMD ["uvicorn","apps.api.aegis.api:app","--host","0.0.0.0","--port","8000"]
