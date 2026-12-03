#!/usr/bin/env sh
# Runs as root for a few milliseconds to fix up the two things a bind-mounted,
# non-root container cannot fix for itself, then drops to `feral` (uid 10001).
#
# 1. Host bind mounts arrive owned by the host user, so the unprivileged
#    process could not write the report or the ledger.
# 2. /var/run/docker.sock is root:<host gid> 0660. The socket's gid differs per
#    host (988, 999, 0 under Docker Desktop), so it is read at boot instead of
#    being baked in at build time. The gid is added as a supplementary group,
#    which needs no `passwd` package (groupadd/usermod) in the slim image.
set -eu

mkdir -p /work/reports /work/state
chown -R feral:feral /work/reports /work/state

GROUPS=10001
if [ -S /var/run/docker.sock ]; then
    SOCK_GID="$(stat -c '%g' /var/run/docker.sock)"
    [ "$SOCK_GID" = "10001" ] || GROUPS="$GROUPS,$SOCK_GID"
fi

exec setpriv --reuid=10001 --regid=10001 --groups "$GROUPS" -- "$@"
