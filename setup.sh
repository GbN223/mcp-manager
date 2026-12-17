#!/bin/sh
cd "$(dirname "$0")" && npm install --omit=dev --no-audit --no-fund && node dashboard.mjs setup "$@"
