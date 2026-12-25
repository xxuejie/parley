#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
r"""Show what the spec does at a stuck replay step.

Given a trace, the generated replay module and a 1-based step index N (the step that
could not be replayed: recorded state N-1 -> N), build a probe module whose Init pins the
recorded pre-state and whose only enabled action is the *named* spec action, unconstrained
by the recording. TLC then prints the successor the spec produces (or reports that the
action is disabled), which `replay_diff.py` cannot show.

  python3 scripts/probe_step.py build/traces/byz_5.jsonl 27 ServerAdvanceTick
  python3 scripts/probe_step.py build/traces/cov_107.jsonl 14 ByzServerEquivocate Players

A 4th argument gives the quantifier's domain for a parametric action (p \in Players).

The recorded post-state is printed alongside for comparison.
"""
import json
import re
import subprocess
import sys
import tempfile
import os

VARS = ("server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, "
        "stalled, server_windows, used_windows, server_receipted, issued_ckpts, best_ack, "
        "server_gone, sent, send_tick, k_acked, connected, receipted, ckpts_recv, protested, "
        "issued_acks, equiv_proven, net, inbox_stall, inbox_order, inbox_chal, inbox_ack, inbox_inputs, "
        "witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged, "
        "judged_k_last, server_slashed, withheld, snap_hold, inbox_mute, byz_ops, byz_p_ops").split(", ")


def tlc_state_vars(block):
    r"""Parse TLC's printed `/\ name = value` lines (with continuations) into a dict."""
    out, cur = {}, None
    for ln in block.splitlines():
        m = re.match(r"^/\\ (\w+) = (.*)$", ln)
        if m:
            cur = m.group(1)
            out[cur] = m.group(2)
        elif cur is not None and ln.startswith(" "):
            out[cur] += " " + ln.strip()
        else:
            cur = None
    return out


def norm(x):
    """Loose normalisation so TLA+ and JSON renderings of the same value compare equal."""
    x = re.sub(r"\s+", "", x)
    x = x.replace("<<", "[").replace(">>", "]")
    x = x.replace("|->", ":").replace("TRUE", "true").replace("FALSE", "false")
    x = re.sub(r'"([^"]*)"', r"\1", x)  # strings unquoted, both sides
    x = x.replace("set:", "")           # {"set":[...]} wrappers in the JSON
    return x


def main():
    if len(sys.argv) not in (4, 5):
        print(__doc__)
        sys.exit(2)
    trace_path, step, action = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    dom = sys.argv[4] if len(sys.argv) == 5 else None
    act = action if dom is None else r"(\E x \in %s : %s(x))" % (dom, action)
    enabled = "ENABLED %s" % act
    lines = [json.loads(l) for l in open(trace_path) if l.strip()]
    rec_before, rec_after = lines[step - 1]["state"], lines[step]["state"]
    base = os.path.splitext(trace_path)[0]
    src = open(base + ".tla").read()
    cfg = open(base + ".cfg").read()
    name = re.search(r"---- MODULE (\S+) ----", src).group(1)
    src = src.replace("---- MODULE %s ----" % name, "---- MODULE Probe ----", 1)
    src = src.replace("ReplayInit == idx = 1 /\\ stuck = FALSE /\\ State(1)",
                      "ReplayInit == idx = %d /\\ stuck = FALSE /\\ State(%d)" % (step - 1, step - 1))
    old_next = """  ELSE ~stuck /\\ idx < TraceLen /\\
       ( \\/ Step
         \\/ (~ENABLED(Step) /\\ stuck' = TRUE /\\ UNCHANGED <<idx, vars>>) )"""
    assert old_next in src, "replay template changed"
    new_next = """  ELSE ~stuck /\\ idx < TraceLen /\\
       ( \\/ %s /\\ idx' = %d /\\ UNCHANGED stuck
         \\/ (~(%s) /\\ stuck' = TRUE /\\ UNCHANGED <<idx, vars>>) )""" % (act, step, enabled)
    src = src.replace(old_next, new_next)
    src = src.replace("NoStuck == ~stuck", "NoStuck == ~stuck\nStopHere == idx # %d\nEnabledNow == %s" % (step, enabled))
    cfg = cfg.split("INVARIANTS")[0] + "INVARIANT\n  StopHere\n  EnabledNow\n"
    d = tempfile.mkdtemp(prefix="parley-probe-")
    for extra in ("ParleyChannel.tla",):
        p = os.path.join(os.path.dirname(base), extra)
        if os.path.exists(p):
            open(os.path.join(d, extra), "w").write(open(p).read())
    open(os.path.join(d, "Probe.tla"), "w").write(src)
    open(os.path.join(d, "Probe.cfg"), "w").write(cfg)
    r = subprocess.run(["tlc", "-workers", "2", "-metadir", os.path.join(d, "meta"), "-config",
                        os.path.join(d, "Probe.cfg"), os.path.join(d, "Probe.tla")],
                       capture_output=True, text=True)
    log = r.stdout + r.stderr
    if "EnabledNow is violated" in log:
        print("%s is NOT ENABLED in the recorded pre-state (step %d)" % (action, step))
        return
    if "StopHere is violated" not in log:
        print(log[-3000:])
        sys.exit(1)
    blk = log[log.index("State 2:"):]
    spec = tlc_state_vars(blk)
    print("%s enabled; spec successor vs recorded post-state (step %d):" % (action, step))
    for v in VARS:
        if v not in spec:
            continue
        s = norm(spec[v])
        rj = json.dumps(rec_after.get(v))
        if s != norm(rj):
            print("--- %s\n  spec: %s\n  rec : %s" % (v, spec[v][:900], rj[:900]))


if __name__ == "__main__":
    main()
