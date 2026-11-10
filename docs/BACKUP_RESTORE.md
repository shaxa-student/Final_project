# Backup and restore

Backups contain the database and potentially hostile quarantined files. Store them privately, retain `.env` secrets separately in an encrypted secret store, and never execute their samples. Both helpers require a new destination directory and write checksum manifests. Restore verifies checksums before changing the destination, replaces database objects, and requires explicit confirmation. Unrelated files already present in target storage are not deleted.

## Compose deployment (default commands)

On this host Docker requires sudo:

```sh
sudo make backup DEST=/secure/backups/aegis-2026-10-16
sudo make restore SOURCE=/secure/backups/aegis-2026-10-16 CONFIRM=1
make doctor
```

The helper stops API and worker/beat writers for a consistent snapshot, runs `pg_dump` inside the database container, and archives the private quarantine/report volumes through the non-root application image. It writes `database.dump`, `storage.tar.gz` and `manifest.json` into a mode-0700 directory, then resumes the writers. Restore rejects unsafe archive member paths/types, uses `pg_restore`, and extracts as the application user. A failed restore leaves writers stopped for operator inspection. Back up the current deployment before replacing it.

For a separate Compose project, use `.venv/bin/python -m scripts.compose_backup restore DIRECTORY --project PROJECT --confirm --leave-stopped` with Docker access. Its database and storage volumes must already be initialized using the same Compose configuration. `scripts.compose_backup_check` creates a uniquely named disposable project, restores a real backup there and verifies every sample/report content hash; it removes only that test project's resources afterward. Never use `docker compose down -v` as a normal stop operation.

## Native deployment

The native helper follows database/storage paths in `.env`. Stop its writers explicitly:

```sh
make local-down
make local-backup DEST=/secure/backups/aegis-native-2026-10-16
make local-up
```

Restore into the explicitly configured native destination:

```sh
make local-down
make local-restore SOURCE=/secure/backups/aegis-native-2026-10-16 CONFIRM=1
make local-up
make doctor
```

Native archives use Python's `data` extraction filter. `scripts.backup_check` validates an existing native backup in a disposable database and storage tree. Native and Compose backup formats are distinct; use the matching helper. Test restores in a separate environment and verify content hashes, workspace authorization, representative reports and migration version before using the recovered service.

## Retention

Retention is an explicit dry-run-first operation. Use `.venv/bin/python -m scripts.retention` natively, or `sudo docker compose --env-file .env -f infra/compose.yaml run --rm --no-deps api python -m scripts.retention` for Compose. Stop workers, review the count, then pass `--confirm` to purge expired samples. `make clean-fixtures CONFIRM=1` targets Compose; `make local-clean-fixtures CONFIRM=1` targets native storage. They only remove samples tagged `fixture`, never guessing by filename/hash.
