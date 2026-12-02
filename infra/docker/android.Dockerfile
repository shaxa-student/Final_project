FROM node:22-bookworm-slim AS observer
WORKDIR /observer
COPY infra/instrumentation/package.json infra/instrumentation/package-lock.json ./
RUN npm ci --ignore-scripts
COPY infra/instrumentation/agent.js ./
RUN npm run build

FROM aegisre-api:android
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libx11-6 libxcb1 libnss3 libdbus-1-3 libpulse0 libxcomposite1 libxcursor1 libxi6 libxtst6 libxrandr2 libxrender1 libxkbcommon0 libgl1 libegl1 libvulkan1 && rm -rf /var/lib/apt/lists/*
COPY services/sandbox/android_guest.py /opt/android_guest.py
COPY services/sandbox/observations.py /app/services/sandbox/observations.py
COPY services/sandbox/instrumentation.py /app/services/sandbox/instrumentation.py
COPY services/sandbox/scenarios.py /app/services/sandbox/scenarios.py
COPY services/sandbox/network_simulation.py /app/services/sandbox/network_simulation.py
COPY services/analysis/apk_repair.py /app/services/analysis/apk_repair.py
COPY services/analysis/apk_bundle.py /app/services/analysis/apk_bundle.py
COPY --from=observer /observer/dist/agent.js /opt/observer.js
USER 10001:10001
ENV HOME=/work ANDROID_SDK_ROOT=/sdk
ENTRYPOINT ["/app/.venv/bin/python", "/opt/android_guest.py"]
