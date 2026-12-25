---------------------------- MODULE TraceValidate -------------------------------
(* SPDX-License-Identifier: Apache-2.0 *)
(***************************************************************************)
(* TraceValidate — replays a C DST trace against ParleyChannel.            *)
(*                                                                         *)
(* The DST (sim/parley_sim.c + sim/parley_trace.c) projects the whole C    *)
(* system onto the spec's variables after every protocol step and writes    *)
(* one JSON state per step. scripts/trace_to_tla.py inserts those states   *)
(* as the sequence `Trace` below (replacing the two @@ lines) and writes   *)
(* TraceReplay_<name>.tla / .cfg. TLC then requires every consecutive      *)
(* pair to be a legal ParleyChannel Next transition landing exactly on     *)
(* the next recorded state — otherwise `stuck` becomes TRUE and NoStuck    *)
(* is violated at that step — and checks every spec invariant on every     *)
(* replayed state.                                                         *)
(*                                                                         *)
(* Players and commands are STRINGS in the replay config ("p1", "cA") so   *)
(* that the trace's records `[p1 |-> ...]` have the same domains as the    *)
(* spec's functions over Players.                                          *)
(*                                                                         *)
(* This file is a TEMPLATE: run it through scripts/trace_to_tla.py.        *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC, ParleyChannel

TraceLen == 0                                   \* @@TRACELEN@@
Trace == <<>>                                   \* @@TRACE@@

VARIABLE idx, stuck

(* The recorded state i as a tuple in the spec's `vars` order (the converter
 * emits the JSON state in exactly this order). Each variable is compared
 * individually: TLA+ has no `State'(i)` (priming a parameterized operator), and
 * `(vars = Trace[idx + 1])'` would prime `idx` as well, so the successor state
 * is spelled out with explicit primes below. *)
State(i) ==
  /\ server_tick      = Trace[i][1]
  /\ match_over       = Trace[i][2]
  /\ end_tick         = Trace[i][3]
  /\ forfeited        = Trace[i][4]
  /\ consec_missing   = Trace[i][5]
  /\ canon_log        = Trace[i][6]
  /\ k_last           = Trace[i][7]
  /\ stalled          = Trace[i][8]
  /\ server_windows   = Trace[i][9]
  /\ used_windows     = Trace[i][10]
  /\ server_receipted = Trace[i][11]
  /\ issued_ckpts     = Trace[i][12]
  /\ best_ack         = Trace[i][13]
  /\ server_gone      = Trace[i][14]
  /\ sent             = Trace[i][15]
  /\ send_tick        = Trace[i][16]
  /\ k_acked          = Trace[i][17]
  /\ connected        = Trace[i][18]
  /\ receipted        = Trace[i][19]
  /\ ckpts_recv       = Trace[i][20]
  /\ protested        = Trace[i][21]
  /\ issued_acks      = Trace[i][22]
  /\ equiv_proven     = Trace[i][23]
  /\ net              = Trace[i][24]
  /\ inbox_stall      = Trace[i][25]
  /\ inbox_order      = Trace[i][26]
  /\ inbox_chal       = Trace[i][27]
  /\ inbox_ack        = Trace[i][28]
  /\ inbox_inputs     = Trace[i][29]
  /\ witness_ticks    = Trace[i][30]
  /\ excused_ticks    = Trace[i][31]
  /\ judge_state      = Trace[i][32]
  /\ settled          = Trace[i][33]
  /\ settled_forfeit  = Trace[i][34]
  /\ tail_judged      = Trace[i][35]
  /\ judged_k_last    = Trace[i][36]
  /\ server_slashed   = Trace[i][37]
  /\ withheld         = Trace[i][38]
  /\ snap_hold        = Trace[i][39]
  /\ inbox_mute       = Trace[i][40]
  /\ byz_ops          = Trace[i][41]
  /\ byz_p_ops        = Trace[i][42]

(* One replayed step: a legal spec transition (Next is ParleyChannel's) whose
 * successor is exactly the next recorded state. *)
Step ==
  /\ idx < TraceLen
  /\ Next
  /\ idx' = idx + 1
  /\ UNCHANGED stuck
  /\ server_tick'     = Trace[idx + 1][1]
  /\ match_over'      = Trace[idx + 1][2]
  /\ end_tick'        = Trace[idx + 1][3]
  /\ forfeited'       = Trace[idx + 1][4]
  /\ consec_missing'  = Trace[idx + 1][5]
  /\ canon_log'       = Trace[idx + 1][6]
  /\ k_last'          = Trace[idx + 1][7]
  /\ stalled'         = Trace[idx + 1][8]
  /\ server_windows'  = Trace[idx + 1][9]
  /\ used_windows'    = Trace[idx + 1][10]
  /\ server_receipted' = Trace[idx + 1][11]
  /\ issued_ckpts'    = Trace[idx + 1][12]
  /\ best_ack'        = Trace[idx + 1][13]
  /\ server_gone'     = Trace[idx + 1][14]
  /\ sent'            = Trace[idx + 1][15]
  /\ send_tick'       = Trace[idx + 1][16]
  /\ k_acked'         = Trace[idx + 1][17]
  /\ connected'       = Trace[idx + 1][18]
  /\ receipted'       = Trace[idx + 1][19]
  /\ ckpts_recv'      = Trace[idx + 1][20]
  /\ protested'       = Trace[idx + 1][21]
  /\ issued_acks'     = Trace[idx + 1][22]
  /\ equiv_proven'    = Trace[idx + 1][23]
  /\ net'             = Trace[idx + 1][24]
  /\ inbox_stall'     = Trace[idx + 1][25]
  /\ inbox_order'     = Trace[idx + 1][26]
  /\ inbox_chal'      = Trace[idx + 1][27]
  /\ inbox_ack'       = Trace[idx + 1][28]
  /\ inbox_inputs'    = Trace[idx + 1][29]
  /\ witness_ticks'   = Trace[idx + 1][30]
  /\ excused_ticks'   = Trace[idx + 1][31]
  /\ judge_state'     = Trace[idx + 1][32]
  /\ settled'         = Trace[idx + 1][33]
  /\ settled_forfeit' = Trace[idx + 1][34]
  /\ tail_judged'     = Trace[idx + 1][35]
  /\ judged_k_last'   = Trace[idx + 1][36]
  /\ server_slashed'  = Trace[idx + 1][37]
  /\ withheld'        = Trace[idx + 1][38]
  /\ snap_hold'       = Trace[idx + 1][39]
  /\ inbox_mute'      = Trace[idx + 1][40]
  /\ byz_ops'         = Trace[idx + 1][41]
  /\ byz_p_ops'       = Trace[idx + 1][42]

ReplayInit == idx = 1 /\ stuck = FALSE /\ State(1)

ReplayNext ==
  \* complete: self-loop so TLC does not report a deadlock at the end
  IF idx = TraceLen THEN UNCHANGED <<idx, vars, stuck>>
  ELSE ~stuck /\ idx < TraceLen /\
       ( \/ Step
         \/ (~ENABLED(Step) /\ stuck' = TRUE /\ UNCHANGED <<idx, vars>>) )

ReplaySpec == ReplayInit /\ [][ReplayNext]_<<vars, idx, stuck>>

NoStuck == ~stuck
=============================================================================
