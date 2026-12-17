"""Synthetic Claude pipe / Codex screen. Only the test observer uses a socket."""

import json
import os
import select
import sys
import time
import tty
from pathlib import Path

home = Path(os.environ["HOME"])
harness, *args = sys.argv[1:]
parent = os.getppid()
deadline = time.monotonic() + 30


def record(*fields):
    # Each process contributes a single atomic write per event.
    with (home / "events.jsonl").open("ab", buffering=0) as out:
        out.write(json.dumps(fields).encode() + b"\n")


def running():
    return parent != 1 and os.getppid() == parent and time.monotonic() < deadline


if harness == "codex" and args[0] == "app-server":
    # The private websocket replies are served by this test's Rust listener.
    assert args[1] == "--listen" and args[2].startswith("unix://")
    os.symlink(home / "observer.sock", args[2][7:])
    while running():
        time.sleep(0.03)
    sys.exit()

if harness == "codex":
    assert args[0] == "--remote" and args[1].startswith("unix://")
    assert not args[2:] or (len(args) == 4 and args[2] == "resume")
    native = args[3] if args[2:] else os.environ["TEST_CODEX_ID"]
    resumed = bool(args[2:])
    tty.setraw(0)
else:
    assert harness == "claude" and args[0] in ("--session-id", "--resume")
    assert args[2:] == ["--print", "--verbose", "--input-format", "stream-json",
                        "--output-format", "stream-json", "--include-partial-messages"]
    native = args[1]
    resumed = args[0] == "--resume"

record("resume" if resumed else "start", harness, native)
received = False
while running():
    if not select.select([0], [], [], 0.03)[0]:
        continue
    data = os.read(0, 4096)
    if not data:
        break
    # One prompt can be split across reads. Record the first byte seen by
    # each process, without persisting prompts, credentials or output.
    if not received:
        record("input", harness, native)
        received = True
