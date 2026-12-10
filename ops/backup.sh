#!/bin/sh
set -eu
umask 077

case "${BACKUP_RETENTION_DAYS:-30}" in
  ''|*[!0-9]*) echo "BACKUP_RETENTION_DAYS must be a non-negative integer" >&2; exit 2 ;;
esac

backup_file="/backups/fraud-detector-$(date -u +%Y%m%dT%H%M%SZ).dump"
temporary_file="${backup_file}.partial"
trap 'rm -f "$temporary_file"' 0 HUP INT TERM
pg_dump \
  --host="${POSTGRES_HOST:-db}" \
  --port="${POSTGRES_PORT:-5432}" \
  --username="$POSTGRES_USER" \
  --dbname="$POSTGRES_DB" \
  --format=custom \
  --no-owner \
  --file="$temporary_file"
mv "$temporary_file" "$backup_file"

find /backups -type f -name 'fraud-detector-*.dump' -mtime "+${BACKUP_RETENTION_DAYS:-30}" -delete