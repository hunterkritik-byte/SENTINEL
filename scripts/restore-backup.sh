#!/usr/bin/env sh
set -eu
: "${SENTINEL_BACKUP_AGE_IDENTITY:?SENTINEL_BACKUP_AGE_IDENTITY is required}"
: "${SENTINEL_RESTORE_DIR:?SENTINEL_RESTORE_DIR is required}"
: "${SENTINEL_BACKUP_STAMP:?SENTINEL_BACKUP_STAMP is required}"
: "${RESTORE_DATABASE_URL:?RESTORE_DATABASE_URL must point to a disposable restore database}"
: "${RESTORE_EVIDENCE_DIR:?RESTORE_EVIDENCE_DIR must point to an empty restore directory}"
[ "${SENTINEL_RESTORE_CONFIRM:-}" = "I_HAVE_VERIFIED_THIS_IS_DISPOSABLE" ] || { echo "Set SENTINEL_RESTORE_CONFIRM to the exact confirmation string." >&2; exit 2; }
[ -d "$RESTORE_EVIDENCE_DIR" ] || { echo "RESTORE_EVIDENCE_DIR must already exist and be empty." >&2; exit 2; }
[ -z "$(find "$RESTORE_EVIDENCE_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ] || { echo "Restore evidence directory must be empty." >&2; exit 2; }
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
pg_restore --clean --if-exists --no-owner --dbname "$RESTORE_DATABASE_URL" "$tmp/database.dump"
tar -xzf "$tmp/evidence.tar.gz" -C "$RESTORE_EVIDENCE_DIR"
printf 'Restore completed to the explicitly configured disposable targets.\n'
