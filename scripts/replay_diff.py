#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Show the recorded transition at the stuck step: which action, which variables changed."""
import json, sys
log, jsonl = sys.argv[1], sys.argv[2]
idx = None
for l in open(log):
    if l.startswith("/\\ idx = "):
        idx = int(l.split("=")[1])
if idx is None:
    sys.exit("no stuck idx found")
L = [json.loads(l) for l in open(jsonl) if l.strip()][1:]
pre, post = L[idx - 1]["state"], L[idx]["state"]
print("stuck at recorded step %d -> %d: action = %s" % (idx, idx + 1, L[idx]["action"]))
for k in pre:
    if pre[k] != post[k]:
        print("  %s:\n      before = %s\n      after  = %s" % (k, json.dumps(pre[k])[:300], json.dumps(post[k])[:300]))
