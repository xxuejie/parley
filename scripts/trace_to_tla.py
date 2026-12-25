#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""trace_to_tla.py — turn a parley_sim JSONL trace into a TLA+ replay module + TLC config.

    python3 scripts/trace_to_tla.py trace.jsonl out.tla out.cfg

The first JSONL line is the header (protocol constants, players); every following line
is {"action": <spec action>, "state": {<spec variable>: <value>}}. The states become the
sequence `Trace` in a copy of spec/TraceValidate.tla, which replays them against
ParleyChannel!Next. Mapping: JSON object -> TLA+ record (keys are the spec's player names
or record fields), {"set": [...]} -> set, array -> sequence, bool -> TRUE/FALSE.
"""
import json
import os
import re
import sys

TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "spec", "TraceValidate.tla")

# the spec's `vars` tuple order (ParleyChannel.tla)
VARS = ["server_tick", "match_over", "end_tick", "forfeited", "consec_missing",
        "canon_log", "k_last", "stalled", "server_windows", "used_windows",
        "server_receipted", "issued_ckpts", "best_ack", "server_gone",
        "sent", "send_tick", "k_acked", "connected", "receipted", "ckpts_recv", "protested",
        "issued_acks", "equiv_proven",
        "net", "inbox_stall", "inbox_order", "inbox_chal", "inbox_ack", "inbox_inputs", "witness_ticks", "excused_ticks",
        "judge_state", "settled", "settled_forfeit", "tail_judged", "judged_k_last",
        "server_slashed", "withheld", "snap_hold", "inbox_mute", "byz_ops", "byz_p_ops"]


def state_tuple(st):
    if set(st.keys()) != set(VARS):
        raise ValueError("state keys differ from the spec's vars: %s" % (set(st.keys()) ^ set(VARS)))
    return "<<" + ", ".join(to_tla(st[v]) for v in VARS) + ">>"


def to_tla(v):
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        if '"' in v or "\\" in v:
            raise ValueError("unsupported string %r" % v)
        return '"' + v + '"'
    if isinstance(v, list):
        return "<<" + ", ".join(to_tla(x) for x in v) + ">>"
    if isinstance(v, dict):
        if set(v.keys()) == {"set"}:
            return "{" + ", ".join(to_tla(x) for x in v["set"]) + "}"
        for k in v.keys():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                raise ValueError("bad record field %r" % k)
        return "[" + ", ".join("%s |-> %s" % (k, to_tla(x)) for k, x in v.items()) + "]"
    raise ValueError("unsupported value %r" % (v,))


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    src, out_tla, out_cfg = sys.argv[1:]
    with open(src) as f:
        lines = [json.loads(l) for l in f if l.strip()]
    header, states = lines[0], lines[1:]
    c = header["config"]
    with open(TEMPLATE) as f:
        tpl = f.read()
    trace = "<<\n" + ",\n".join("  " + state_tuple(s["state"]) for s in states) + "\n>>"
    modname = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(out_tla))[0])
    if not re.match(r"[A-Za-z]", modname):
        modname = "M" + modname
    tpl = tpl.replace("---- MODULE TraceValidate ----", "---- MODULE %s ----" % modname, 1)
    tpl = re.sub(r"^TraceLen == 0 .*$", "TraceLen == %d" % len(states), tpl, count=1, flags=re.M)
    tpl = re.sub(r"^Trace == <<>> .*$", lambda m: "Trace == " + trace, tpl, count=1, flags=re.M)
    if "@@TRACELEN@@" in tpl or "@@TRACE@@" in tpl:
        sys.exit("template markers not replaced")
    with open(out_tla, "w") as f:
        f.write(tpl)
    # TLC resolves EXTENDS relative to the module directory: put the spec beside the replay
    import shutil
    shutil.copy(os.path.join(os.path.dirname(TEMPLATE), "ParleyChannel.tla"), os.path.join(os.path.dirname(os.path.abspath(out_tla)), "ParleyChannel.tla"))
    players = ", ".join('"%s"' % p for p in header["players"])
    cfg = []
    cfg.append("SPECIFICATION ReplaySpec")
    cfg.append("CONSTANTS")
    cfg.append("  Players = {%s}" % players)
    cfg.append('  CmdA = "cA"')
    cfg.append('  CmdB = "cB"')
    for name in ("K", "U", "D", "Warmup", "MaxTicks", "R", "ProtestMin", "M", "WT", "SnapEvery", "MaxByzOps", "MaxByzPlayerOps"):
        cfg.append("  %s = %s" % (name, c[name]))
    cfg.append('  StallPub = "%s"' % c["StallPub"])
    for name in ("ByzServer", "Lossy", "WitnessOn", "InboxInputs"):
        cfg.append("  %s = %s" % (name, "TRUE" if c.get(name, False) else "FALSE"))
    cfg.append("  ByzPlayers = {%s}" % ", ".join('"%s"' % p for p in header.get("byz_players", [])))
    bad = header.get("config", {}).get("bad_replay")
    cfg.append("  BadReplay = %s" % (('"%s"' % bad) if bad else '"none"'))
    cfg.append("INVARIANTS")
    for inv in ("TypeOK", "NoForgedInputSettled", "NoRetroactiveDropSettled", "NoUnpunishedEquivocation",
                "BoundedUnilateralTail", "SuffixMonotonicityEnforced", "NoMaliciousStallForfeit",
                "NoFalseServerSlash", "NoUnpunishedWitnessCensorship", "NoCensoredInputSettled", "NoStuck"):
        cfg.append("  " + inv)
    with open(out_cfg, "w") as f:
        f.write("\n".join(cfg) + "\n")
    print("trace_to_tla: %d states -> %s" % (len(states), os.path.basename(out_tla)))


if __name__ == "__main__":
    main()
