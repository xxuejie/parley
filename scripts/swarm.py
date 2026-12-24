#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Swarm the DST: thousands of seeds x random network and fault configurations, every run
under ASan/UBSan, with TLC trace replay on a sample.

    python3 scripts/swarm.py --runs 10000 [--replay-every 50] [--jobs 8]

Each run must exit 0 with a well-formed trace that ends in a Judge step (a verdict, or OPEN
because the Judge refused every candidate log). Every sampled run is converted to a replay module
and checked by TLC: every C step must be a legal spec transition with all invariants holding.
Prints the verdict histogram and the list of failing configurations.
"""
import argparse, collections, json, os, random, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIM = os.path.join(ROOT, "build", "parley_sim")

HOOKS = ["byz_server_forge", "byz_server_retro_drop", "byz_server_equivocate", "byz_server_withhold_ckpt",
         "byz_server_live_censor", "byz_server_stall_forever"]
P_HOOKS = ["byz_player_withhold_ack", "byz_player_equivocate", "byz_player_disconnect", "byz_player_frame_witness"]

def config(rng):
    a = ["--seed", str(rng.randrange(1, 10**6)), "--ticks", str(rng.choice([8, 12, 12, 16]))]
    a += ["--loss", rng.choice(["0", "0", "0.03", "0.1", "0.3"])]
    if rng.random() < 0.3: a += ["--snap-loss", rng.choice(["0.03", "0.1"])]
    if rng.random() < 0.25: a += ["--burst", rng.choice(["0.1", "0.25", "0.4"])]
    if rng.random() < 0.35: a += ["--delay-ack", rng.choice(["1", "1", "2"])]
    if rng.random() < 0.4: a += ["--witness", "1"]
    if rng.random() < 0.15: a += ["--bad-replay", rng.choice(["0", "1"])]
    if rng.random() < 0.55:
        a += ["--byz-server", "1", "--max-server-ops", rng.choice(["1", "2", "3"])]
        if rng.random() < 0.5: a += ["--hook", rng.choice(HOOKS)]
        if rng.random() < 0.5: a += ["--hook-every", "1"]
        if rng.random() < 0.25: a += ["--byz-no-stall", "1"]
    if rng.random() < 0.35:
        a += ["--byz-players", rng.choice(["p2", "p1,p2"]), "--max-player-ops", rng.choice(["1", "2", "3"])]
        if rng.random() < 0.6: a += ["--p-hook", rng.choice(P_HOOKS)]
        if rng.random() < 0.5: a += ["--hook-every", "1"]
    return a

def run(args, out):
    r = subprocess.run([SIM] + args + ["--out", out], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None, "exit %d: %s" % (r.returncode, (r.stderr.strip().splitlines() or [""])[-1][:160])
    try:
        with open(out) as f:
            lines = [l for l in f if l.strip()]
        last = json.loads(lines[-1])
    except Exception as e:  # malformed trace
        return None, "bad trace: %s" % e
    if "ERROR: AddressSanitizer" in r.stderr or "runtime error" in r.stderr:
        return None, "sanitizer: " + r.stderr.strip().splitlines()[0][:160]
    if not last["action"].startswith("Judge"):
        return None, "no Judge step at the end (%s)" % last["action"]
    return last["state"]["judge_state"], None

def replay(jsonl, tmp):
    base = os.path.join(tmp, "t")
    conv = subprocess.run(["python3", os.path.join(ROOT, "scripts", "trace_to_tla.py"), jsonl, base + ".tla", base + ".cfg"],
                         capture_output=True, text=True)
    if conv.returncode != 0:
        return "convert failed: " + conv.stderr.strip().splitlines()[-1][:160]
    tlc = subprocess.run(["tlc", "-workers", "2", "-difftrace", "-metadir", os.path.join(tmp, "meta"), "-config", base + ".cfg", base + ".tla"],
                        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=600)
    log = tlc.stdout + tlc.stderr
    if "No error has been found" in log:
        return None
    import re
    m = re.search(r"Error: (.*)", log)
    return "TLC: " + (m.group(1) if m else log[-160:])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10000)
    ap.add_argument("--replay-every", type=int, default=50)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--workdir", default=None, help="keep run traces under this directory (CI uploads it on failure)")
    a = ap.parse_args()
    if not os.path.exists(SIM):
        sys.exit("build the DST first: make sim")
    if a.workdir:
        os.makedirs(a.workdir, exist_ok=True)
        tmp = tempfile.mkdtemp(prefix="run-", dir=a.workdir)
    else:
        tmp = tempfile.mkdtemp(prefix="parley-swarm-")
    rng = random.Random(a.seed)
    configs = [(i, config(rng)) for i in range(a.runs)]
    verdicts = collections.Counter(); failures = []; replayed = 0; replay_failures = []
    from concurrent.futures import ThreadPoolExecutor
    def one(item):
        i, args = item
        out = os.path.join(tmp, "t%d.jsonl" % i)
        return i, args, run(args, out)
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for i, args, (verdict, err) in ex.map(one, configs):
            if err:
                failures.append((i, " ".join(args), err)); continue
            verdicts[verdict] += 1
            if (a.replay_every > 0) and (i % a.replay_every == 0):
                replayed += 1
                e = replay(os.path.join(tmp, "t%d.jsonl" % i), tmp)
                if e: replay_failures.append((i, " ".join(args), e))
    print("swarm: %d runs, %d failed, %d replayed by TLC, %d replay failures" % (a.runs, len(failures), replayed, len(replay_failures)))
    for k, v in sorted(verdicts.items(), key=lambda kv: -kv[1]): print("  %-24s %6d" % (k, v))
    for f in failures[:20]: print("  FAIL seed-config#%d: %s -> %s" % f)
    for f in replay_failures[:20]: print("  REPLAY FAIL config#%d: %s -> %s" % f)
    if failures or replay_failures:
        print("traces kept in %s" % tmp); sys.exit(1)
    shutil.rmtree(tmp)

if __name__ == "__main__":
    main()
