#!/bin/sh
# Pentagent container entrypoint.
# Starts as root only to hand the data volume to the "pentagent" user (images
# before this one wrote it as root), then drops root and runs the server.
set -e
if [ "$(id -u)" = "0" ]; then
    chown -R pentagent:pentagent /data
    export HOME=/home/pentagent USER=pentagent
    exec setpriv --reuid=pentagent --regid=pentagent --init-groups "$@"
fi
exec "$@"
