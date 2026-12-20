#!/usr/bin/env sh
set -eu
: "${SENTINEL_BACKUP_AGE_IDENTITY:?SENTINEL_BACKUP_AGE_IDENTITY is required}"
: "${SENTINEL_RESTORE_DIR:?SENTINEL_RESTORE_DIR is required}"
: "${SENTINEL_BACKUP_STAMP:?SENTINEL_BACKUP_STAMP is required}"
command -v age >/dev/null
command -v pg_restore >/dev/null
command -v tar >/dev/null
command -v sha256sum >/dev/null
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
stamp="$SENTINEL_BACKUP_STAMP"
age -d -i "$SENTINEL_BACKUP_AGE_IDENTITY" -o "$tmp/database.dump" "$SENTINEL_RESTORE_DIR/$stamp-database.dump.age"
age -d -i "$SENTINEL_BACKUP_AGE_IDENTITY" -o "$tmp/evidence.tar.gz" "$SENTINEL_RESTORE_DIR/$stamp-evidence.tar.gz.age"
age -d -i "$SENTINEL_BACKUP_AGE_IDENTITY" -o "$tmp/SHA256SUMS" "$SENTINEL_RESTORE_DIR/$stamp-manifest.txt.age"
(
  cd "$tmp"
  sha256sum -c SHA256SUMS
  pg_restore --list database.dump >/dev/null
  tar -tzf evidence.tar.gz >/dev/null
)
printf 'Backup checksums and archive structure verified.\n'
printf 'For a restore drill, use a disposable isolated PostgreSQL database and a separate empty evidence directory.\n'
