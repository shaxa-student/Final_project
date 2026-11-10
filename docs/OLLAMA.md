# Local Ollama

The default model is `qwen3:4b`, downloaded from the official Ollama registry. This host uses Ollama 0.40.5 with CPU inference. No cloud fallback exists.

```sh
# With the official binary available on PATH:
OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 ollama serve
ollama pull qwen3:4b
curl http://127.0.0.1:11434/api/tags
```

The implementation calls `/api/tags` and NDJSON-streaming `/api/chat` with a JSON-schema `format`. It uses structured next-action planning instead of relying on native tool-call support. The tool registry is limited to metadata, strings, indicators, YARA, Android flow, functions, local relations, previously stored provider observations, and previously stored sandbox evidence. It has no shell, URL-fetch, sample-execution or submission tool.

Configuration: `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT`, `OLLAMA_CONTEXT`, `OLLAMA_MAX_TOKENS`, `OLLAMA_TEMPERATURE`, `AGENT_MAX_STEPS`. Defaults are 360 seconds/request, 8192 context tokens, 2048 output tokens, temperature 0.1 and six planner steps. Compose's integrations worker has concurrency one. Cancellation is checked between streamed chunks and tool steps. A blocked HTTP read can last until its configured timeout.

Claims require known evidence IDs and a supporting excerpt appearing verbatim in cited evidence JSON. Unsupported claims fail validation. Draft output is explicitly labeled `unvalidated_draft`; it is replaced by validated conclusions or a failure. Excerpt/citation checking is not proof that model reasoning is correct. Analyst review remains necessary.

Local services are allowed in offline mode. Do not configure the base URL to a cloud inference endpoint if data must stay local. Embeddings and additional cloud providers are not implemented.

References: [Ollama chat API](https://docs.ollama.com/api/chat), [Ollama model library](https://ollama.com/library/qwen3).

## This host: reuse loopback Ollama from Compose

A project-owned `socat` bridge listens only on the Docker gateway interface `172.18.0.1:11435`, accepts sources in the `aegisre_gateway` subnet (`172.18.0.0/16`), and forwards to loopback port 11434. It does not bind the LAN interface. The native Ollama process and model are shared; no second inference server is started.

The ignored local `.env` has `OLLAMA_BRIDGE_BIND=172.18.0.1`, `OLLAMA_BRIDGE_NETWORK=172.18.0.0/16` and `DOCKER_OLLAMA_BASE_URL=http://172.18.0.1:11435`. `make local-up` starts the bridge, and `make local-down` stops it. On another machine, obtain the actual gateway/subnet with `docker network inspect aegisre_gateway`, install `socat` if necessary, and set these values only after verifying the network. Do not copy this host's addresses blindly. An empty bridge setting leaves it disabled.

CPU-only prompt evaluation can take several minutes. The default inference read timeout is 360 seconds, and metadata/function retrieval has explicit bounds. Citations still point to complete stored evidence. If a model returns invalid citations, the investigation fails instead of displaying an unsupported conclusion.

## Automatic upload assessment

`AUTOMATIC_AI=true` queues a summary after each completed/partial analysis. The automatic path uses one bounded structured model request to prioritize up to three verified observations. Published statements and citations are constructed from stored evidence, so the model cannot invent filenames-as-malware claims or percentages. The advanced question-driven agent remains available behind More. An automatic report follows the summary; failures and missing model coverage remain explicit.
