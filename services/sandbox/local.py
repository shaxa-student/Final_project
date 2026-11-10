import hashlib

import httpx

from apps.api.aegis.config import settings
from services.analysis.process import Unavailable


class LocalSandbox:
    def __init__(self):
        config = settings()
        if not config.local_sandbox_url or not config.local_sandbox_token:
            raise Unavailable("Local VM sandbox is not installed; run the sandbox setup helper")
        self.client = httpx.Client(
            base_url=config.local_sandbox_url,
            headers={"Authorization": "Bearer " + config.local_sandbox_token},
            timeout=120,
            trust_env=False,
        )

    def health(self):
        response = self.client.get("/health", timeout=5)
        response.raise_for_status()
        return response.json()

    def submit(self, path, job_id):
        data = path.read_bytes()
        response = self.client.post(
            "/jobs/" + job_id,
            content=data,
            headers={
                "X-SHA256": hashlib.sha256(data).hexdigest(),
                "Content-Type": "application/octet-stream",
            },
        )
        response.raise_for_status()
        return response.json()

    def status(self, job_id):
        response = self.client.get("/jobs/" + job_id)
        response.raise_for_status()
        return response.json()

    def close(self):
        self.client.close()
