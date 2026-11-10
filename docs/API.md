# Android API

Interactive schema: `/api/openapi.json`. All protected routes use an authenticated session; mutations require `X-CSRF-Token`. Objects are workspace-scoped.

- `POST /api/v1/samples/upload`: raw APK bytes, `X-Filename`; rejects desktop/non-APK content regardless of extension.
- `POST /samples/{id}/analyses`: Android stages only; full safety stages are always included.
- `GET /samples/{id}/briefing`: progress, risk, security findings, automatic AI, runtime status and latest report.
- `GET /samples/{id}/evidence`, `/android`, `/strings`, `/indicators`, `/rules`, `/behavior`: stored facts and source locations.
- `POST /samples/{id}/sandbox/submit`: `{consent:true}`; isolated Android VM job. Poll `/sandbox/tasks/{id}` or `/samples/{id}/sandbox/tasks`.
- `POST /samples/{id}/intelligence/refresh`: opted-in hash-only reputation lookup.
- `POST /ai/investigations`: optional focused questions; normal uploads already generate AI automatically.
- `POST /reports`, `GET /reports/{id}/download?format=pdf|html|json`: versioned reports.
- `GET /settings/connectors`, `/system/capabilities`: current configuration and Android VM readiness.

Prefixes omitted above start with `/api/v1`. Desktop function routes and desktop stage names are no longer accepted.
