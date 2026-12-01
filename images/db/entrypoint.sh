#!/bin/sh
set -e
/usr/local/bin/ssh-setup.sh
exec docker-entrypoint.sh "$@"
