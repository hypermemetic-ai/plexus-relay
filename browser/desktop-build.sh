#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist/novnc
cp desktop.js tabs.js dist/
cp ../../plexus/webrtc/browser.js dist/webrtc.js
cp -R node_modules/@novnc/novnc/{core,vendor,LICENSE.txt,AUTHORS,docs} dist/novnc/
# Mark only completed visible canvas draws, including asynchronous decodes.
(cd .. && git apply --directory=browser/dist/novnc browser/present.patch)
