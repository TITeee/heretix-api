#!/bin/sh
# Installed as `pnpm` in the image, which has no package manager: pnpm and npm bring
# their own dependencies, and those have vulnerabilities of their own. Runs a script of
# package.json, so that `docker compose exec app pnpm import:nvd full` works.
set -e

[ "$1" = "run" ] && shift
case "${1:-}" in
  "" | -*)
    echo "usage: pnpm <script of package.json> [arguments]" >&2
    exit 2
    ;;
esac

script=$1
shift
[ "${1:-}" = "--" ] && shift
cd /app
exec node --run "$script" -- "$@"
