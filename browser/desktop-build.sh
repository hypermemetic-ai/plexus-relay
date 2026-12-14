#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist/novnc
cp desktop.js dist/
cp -R node_modules/@novnc/novnc/{core,vendor,LICENSE.txt,AUTHORS,docs} dist/novnc/
