#!/bin/sh
cd "$(dirname "$0")" && (nohup node dashboard.mjs open >/dev/null 2>&1 &)
