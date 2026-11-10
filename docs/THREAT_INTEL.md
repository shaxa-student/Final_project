# Reputation providers

No paid API key is required for CIRCL known-file hash lookup or the MalwareBazaar public recent CSV feed. CIRCL receives the requested hash. The recent feed is downloaded as metadata and searched locally; it is not a full historical database. A known-file match is not a clean verdict, and an absent feed/hash match is not proof of safety.

VirusTotal and the full MalwareBazaar API remain available when their API keys are configured. Without keys they are omitted from requests, rather than displayed as functioning integrations. Keys are never exposed to the browser.

External requests require `OFFLINE_MODE=false`, the workspace's external lookup policy and explicit refresh consent. The installed host allows external connections; each workspace controls disclosure. Requests never upload APK bytes or contact extracted destinations. Provider results preserve status, timestamp, provenance and limited caching. Public endpoints have been exercised live; mocked contracts cover positive/negative/schema cases.

[CIRCL hashlookup](https://circl.lu/services/hashlookup/) · [MalwareBazaar API and public exports](https://bazaar.abuse.ch/api/) · [VirusTotal file reports](https://docs.virustotal.com/reference/file-info)

## Local Android historical catalog

`scripts/update_android_reputation.py` streams the official [public full metadata export](https://bazaar.abuse.ch/export/csv/full/), retains only APK SHA-256 records, validates the SQLite index, and atomically replaces the previous snapshot. It downloads metadata, never malware samples. Exact lookup happens locally without disclosing the submitted hash. A match is attributed to the public provider and contributes 85/100 combined triage points; it contributes zero independent behavioral points. Absence from the feed is unknown, never clean. Missing/corrupt catalogs and snapshots older than 72 hours create coverage warnings.

```sh
.venv/bin/python -m scripts.update_android_reputation
sudo /usr/bin/python3 scripts/install_android_catalog_timer.py
```

The installed daily systemd timer runs as the workspace owner, and a failed update leaves the previous catalog in place. Native and Compose readers share the same catalog, mounted read-only in the application containers. Inspect `systemctl status aegis-android-catalog.timer` and `journalctl -u aegis-android-catalog.service` for update health. This feed is supplemental reputation evidence, not a current comprehensive Android malware census.
