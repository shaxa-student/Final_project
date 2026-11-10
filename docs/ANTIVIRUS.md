# Offline antivirus and current signatures

The `antivirus` stage runs bounded local ClamAV scans without sending samples or hashes externally. A positive scan is an engine assertion, not observed execution. No match does not establish safety. Encrypted/broken content and expansion-limit alerts are incomplete inspection, not malware detections.

Database publication times and versions are retained with each scan. The daily database's embedded timestamp determines freshness; copying an old database does not make it fresh. The default stale threshold is 72 hours (`CLAMAV_MAX_SIGNATURE_AGE_HOURS`). Missing or stale coverage is explicit in assessments.

## This host

ClamAV and official signatures are installed and live-tested. Native engine: 1.4.6; Compose: 1.4.3; daily database: 28158 on 2026-10-19. The package's `clamav-freshclam` system service is active and checks hourly. Local settings use `CLAMAV_DATABASE=/var/lib/clamav` and `CLAMAV_DATABASE_HOST=/var/lib/clamav`. Compose analyzers mount this directory read-only. **Use this existing updater; do not start a second updater against the same database.**

Earlier download failures were resolved when the connection recovered. Package SHA-256 checks matched repository metadata. The project-directory native updater was denied by the host's AppArmor policy; the app uses the standard system-managed database instead. AppArmor was not disabled.

## Fresh installation

The backend Dockerfile installs `clamav` and `clamav-freshclam`. For a project-owned writable database directory, run `make update-signatures` after building. For unattended updates, the optional Compose `signature-updates` profile runs FreshClam six times daily:

```sh
sudo docker compose --env-file .env -f infra/compose.yaml --profile signature-updates up -d signatures
```

Set `SIGNATURE_UID`/`SIGNATURE_GID` to the owner of the database directory (defaults 1000:1000), and use a writable `CLAMAV_DATABASE_HOST`. This updater has no quarantine or report mount, no application credentials, no Linux capabilities and a read-only root filesystem. It contacts the official ClamAV database service. It preserves FreshClam's CDN cooldown file and uses a lock to prevent duplicate project updaters.

Alternatively use the operating system FreshClam service and point both settings at its database directory, as on this host. Do not run both update methods on the same database. Standalone custom-directory command: `python -m scripts.update_antivirus --daemon`; the directory must be writable and permitted by the OS security policy.

Re-uploading a completed sample now starts a fresh analysis; it does not return the old report as a new scan. See [executed validation and detection limits](DETECTION_UPDATE.md). Antivirus is one source alongside independent static correlations, Android YARA, manifest/DEX inspection and Quark flow correlations.

Official references: [signature management](https://docs.clamav.net/manual/Usage/SignatureManagement.html) and [scanning](https://docs.clamav.net/manual/Usage/Scanning.html).
