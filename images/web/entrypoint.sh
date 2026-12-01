#!/bin/sh
set -e
/usr/local/bin/ssh-setup.sh
exec nginx -g 'daemon off;'
