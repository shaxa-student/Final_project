# Development

Use `.bootstrap/bin/uv sync --frozen` and `npm ci --prefix apps/web`. `make verify` runs lint/format, typing, backend tests and frontend tests/build. `make local-migrate` updates the native database; `make local-up` starts local services. Compose uses the locked backend/web Dockerfiles and a separate database.

Keep APK handling content-based and bounded. Never execute fixtures on the host. Test incomplete/malformed inputs, benign controls and provenance. New risk correlations require negative controls; a method name or upstream aggregate label alone is insufficient. Document limitations instead of silently treating missing evidence as clean.
