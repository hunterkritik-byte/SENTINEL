#!/usr/bin/env sh
set -eu
: "${DATABASE_URL:?DATABASE_URL is required}"
: "${SENTINEL_EVIDENCE_DIR:?SENTINEL_EVIDENCE_DIR is required}"
: "${SENTINEL_BACKUP_AGE_RECIPIENT:?SENTINEL_BACKUP_AGE_RECIPIENT is required}"
command -v pg_dump >/dev/null
command -v tar >/dev/null
command -v age >/dev/null
command -v sha256sum >/dev/null
umask 077
root="${SENTINEL_BACKUP_DIR:-./backups}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$root"
pg_dump --format=custom --no-owner --no-acl "$DATABASE_URL" > "$tmp/database.dump"
tar -czf "$tmp/evidence.tar.gz" -C "$SENTINEL_EVIDENCE_DIR" .
(
  cd "$tmp"
  sha256sum database.dump evidence.tar.gz > SHA256SUMS
)
age -r "$SENTINEL_BACKUP_AGE_RECIPIENT" -o "$root/$stamp-database.dump.age" "$tmp/database.dump"
age -r "$SENTINEL_BACKUP_AGE_RECIPIENT" -o "$root/$stamp-evidence.tar.gz.age" "$tmp/evidence.tar.gz"
age -r "$SENTINEL_BACKUP_AGE_RECIPIENT" -o "$root/$stamp-manifest.txt.age" "$tmp/SHA256SUMS"
printf 'Encrypted backup created: %s\n' "$stamp"
printf 'Copy all three .age files to a separate access-controlled off-site object store.\n'
