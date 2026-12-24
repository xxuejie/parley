#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print the Byzantine fault actions in a trace, compactly (used by `make trace-replay-byz`)."""
import json
import sys

names = []
for line in open(sys.argv[1]):
    if not line.strip():
        continue
    a = json.loads(line).get("action", "")
    if a.startswith("Byz"):
        names.append(a[9:].replace("Server", "S:").replace("Player", "P:"))
print(" ".join(names) if names else "(none fired)")
