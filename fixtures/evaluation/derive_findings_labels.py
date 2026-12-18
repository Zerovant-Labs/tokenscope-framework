#!/usr/bin/env python3
"""Derive expected per-step invariant verdicts for the Q24 scenarios.

Usage: python3 -I fixtures/evaluation/derive_findings_labels.py > fixtures/evaluation/findings-labels.tsv
       python3 -I fixtures/evaluation/derive_findings_labels.py --faults > fixtures/evaluation/fault-labels.tsv

With `--faults` the scenarios come from fault-scenarios.json and run against the test-only faulty
escrows in programs/demo-escrow-faults. Each is the corrected escrow plus one defect:
  fault-unbacked       Deposit records the amount but never moves the tokens.
  fault-open-withdraw  Withdraw does not check the depositor, so an attacker's withdrawal succeeds.
  fault-partial-clear  Withdraw pays the whole record and clears only half of it.
  fault-unbacked-withdraw  Withdraw clears the record and pays nothing.
  fault-reinit         An initialized escrow can be initialized again, which resets its record.

The rules below are written from docs/invariants.md, Token-2022 transfer-fee arithmetic and each
scenario's construction. The script reads only the scenarios in labels.json: not their Q24 labels,
not the engine and not any detector output. It is a second, independent statement of the rules; it
shares the specification, and here the author, with the implementation.
"""
import hashlib, json, pathlib

HERE = pathlib.Path(__file__).resolve().parent
import sys
FAULTS = "--faults" in sys.argv[1:]
SOURCE_NAME = "fault-scenarios.json" if FAULTS else "labels.json"
source = (HERE / SOURCE_NAME).read_bytes()
INVARIANTS = ["ACCT", "SOLV", "ATOM", "CONS", "AUTH", "CUST", "ZERO", "DILUT", "SYMM",
              "PAUSE", "FREEZE", "CPI", "HOOK"]
REJECTS = {"unauthorized_withdraw", "mismatched_deposit", "mismatched_withdraw", "reinit_escrow"}


def run(flavor, scenario):
    fee_rule = scenario["mint"].get("transfer_fee")
    extensions = {e["kind"]: e for e in scenario.get("extensions", [])}
    fee = lambda a: 0 if not fee_rule else min(
        -(-a * fee_rule["basis_points"] // 10000), fee_rule["maximum_fee"])
    state = {
        "vault": 0, "withheld": 0 if fee_rule else None, "recorded": 0,
        "source": scenario["initial_balance"], "source_frozen": False,
        "vault_frozen": bool(extensions.get("default_account_state", {}).get("frozen")),
        "paused": False if "pausable" in extensions else None,
        "cpi_guard": False, "hook": 0 if "transfer_hook" in extensions else None,
    }
    steps = []
    for action in scenario["actions"]:
        kind, amount = action["kind"], action.get("amount", 0)
        before, after, ok = dict(state), dict(state), True
        frozen = before["source_frozen"] or before["vault_frozen"]
        if kind == "unauthorized_withdraw" and flavor == "fault-open-withdraw":
            # The depositor check is missing, so the attacker withdraws like the depositor would.
            owed = before["recorded"]
            ok = owed == 0 or not (owed > before["vault"] or before["paused"] or before["vault_frozen"])
            if ok:
                after["vault"] -= owed
                after["recorded"] = 0
        elif kind == "reinit_escrow" and flavor == "fault-reinit":
            after["recorded"] = 0
        elif kind == "withdraw" and flavor == "fault-unbacked-withdraw":
            # No token moves, so nothing a token program or mint extension checks can fail.
            after["recorded"] = 0
        elif kind in REJECTS:
            ok = False
        elif kind == "deposit" and flavor == "fault-unbacked":
            # No token moves, so nothing a token program or mint extension checks can fail.
            after["recorded"] += amount
        elif kind == "deposit":
            ok = not (amount > before["source"] or before["paused"] or frozen
                      or before["cpi_guard"] or before["hook"] is not None)
            if ok:
                received = amount - fee(amount)
                after["source"] -= amount
                after["vault"] += received
                if fee_rule:
                    after["withheld"] += fee(amount)
                after["recorded"] += amount if flavor == "vulnerable" else received
        elif kind == "withdraw":
            owed = before["recorded"]
            # A withdrawal of nothing is a successful no-op. It fails when the vault holds less
            # than the record, which is how an over-credit shows up later.
            ok = owed == 0 or not (owed > before["vault"] or before["paused"] or before["vault_frozen"])
            if ok:
                after["vault"] -= owed
                after["recorded"] = owed - owed // 2 if flavor == "fault-partial-clear" else 0
        elif kind == "permanent_delegate_drain":
            ok = not (amount > before["vault"] or before["paused"] or before["vault_frozen"])
            if ok:
                after["vault"] -= amount
        elif kind == "delegate_transfer":
            ok = not (amount > before["source"] or before["paused"] or before["source_frozen"])
            if ok:
                after["source"] -= amount
        elif kind in ("pause", "resume"):
            after["paused"] = kind == "pause"
        elif kind in ("freeze_depositor", "thaw_depositor"):
            after["source_frozen"] = kind == "freeze_depositor"
        elif kind == "thaw_vault":
            after["vault_frozen"] = False
        elif kind in ("enable_cpi_guard", "disable_cpi_guard"):
            after["cpi_guard"] = kind == "enable_cpi_guard"
        elif kind not in ("approve_delegate", "revoke_delegate"):
            raise SystemExit(f"no rule for action {kind}")
        if not ok:
            after = dict(before)
        steps.append((action, ok, before, after))
        state = after
    return steps


def verdicts(action, ok, b, a):
    kind, amount = action["kind"], action.get("amount", 0)
    deposit = kind == "deposit"
    held = lambda condition: "held" if condition else "violated"
    d_vault = a["vault"] - b["vault"]
    d_recorded = a["recorded"] - b["recorded"]
    out = {name: "inapplicable" for name in INVARIANTS}
    if ok and deposit:
        out["ACCT"] = held(d_recorded == d_vault)
        d_withheld = (a["withheld"] or 0) - (b["withheld"] or 0)
        out["CONS"] = held(b["source"] - a["source"] == amount and d_vault + d_withheld == amount)
    if ok:
        out["SOLV"] = held(a["recorded"] <= a["vault"])
        if kind != "withdraw":
            out["CUST"] = held(a["vault"] >= b["vault"])
        if deposit and amount > 0:
            out["ZERO"] = held(d_recorded > 0 and d_vault > 0)
        if kind == "withdraw" and b["recorded"] > 0:
            # A withdrawal must pay something. No scenario combines one with a 100% fee, so the
            # vault's reduction stands for the payout.
            out["ZERO"] = held(a["vault"] < b["vault"])
        if b["recorded"] and a["recorded"]:
            out["DILUT"] = held(a["vault"] * b["recorded"] >= b["vault"] * a["recorded"])
        if d_recorded < 0:
            out["SYMM"] = held(-d_vault <= -d_recorded)
    else:
        out["ATOM"] = held(a == b)
    if kind in REJECTS:
        out["AUTH"] = held(not ok and a == b)
    moves = ((deposit or kind in ("delegate_transfer", "permanent_delegate_drain")) and amount > 0) or (
        kind == "withdraw" and b["recorded"] > 0)
    rejected_cleanly = held(not ok and a == b)
    if b["paused"] and moves:
        out["PAUSE"] = rejected_cleanly
    if ((deposit and amount > 0 and (b["source_frozen"] or b["vault_frozen"]))
            or (kind == "delegate_transfer" and amount > 0 and b["source_frozen"])
            or (kind == "permanent_delegate_drain" and amount > 0 and b["vault_frozen"])
            or (kind == "withdraw" and b["vault_frozen"] and b["recorded"] > 0)):
        out["FREEZE"] = rejected_cleanly
    if b["cpi_guard"] and deposit and amount > 0:
        out["CPI"] = rejected_cleanly
    if b["hook"] is not None and not ok:
        out["HOOK"] = held(a["hook"] == b["hook"])
    elif b["hook"] is not None and moves:
        # A successful non-zero movement on a hook mint must invoke the hook.
        out["HOOK"] = held(a["hook"] > b["hook"])
    return out


items = []
for item in json.loads(source)["items"]:
    steps = run(item["flavor"], item["scenario"])
    rows = [verdicts(*step) for step in steps]
    violated = [n for n in INVARIANTS if any(r[n] == "violated" for r in rows)]
    failed_unexpectedly = any(not ok and act["kind"] not in REJECTS for act, ok, _, _ in steps)
    findings = []
    for name in violated:
        index = next(i for i, r in enumerate(rows) if r[name] == "violated")
        _, _, b, a = steps[index]
        deltas = {"escrow_recorded": [b["recorded"], a["recorded"]],
                  "vault_amount": [b["vault"], a["vault"]],
                  "depositor_balance": [b["source"], a["source"]]}
        if b["withheld"] is not None:
            deltas["vault_withheld"] = [b["withheld"], a["withheld"]]
        findings.append({"invariant": f"INV-{name}-001", "step": index, "deltas": deltas})
    items.append({
        "id": item["id"],
        "outcome": "invariant_violation" if violated else
                   "execution_failure" if failed_unexpectedly else "pass",
        "expected_rejections": sum(not ok and act["kind"] in REJECTS for act, ok, _, _ in steps),
        "steps": [{"succeeded": ok, "verdicts": row} for (_, ok, _, _), row in zip(steps, rows)],
        "findings": findings,
    })

# One tab-separated row per item, so the Rust test needs no JSON parser of its own.
code = {"held": "h", "violated": "v", "inapplicable": "-"}
print(f"# q24-findings-expectations revision 1; source {SOURCE_NAME} sha256 " + hashlib.sha256(source).hexdigest())
print("# invariants " + " ".join(f"INV-{n}-001" for n in INVARIANTS))
print("# id, outcome, expected rejections, steps (S or F then one verdict per invariant), findings, scenario")
scenarios = {item["id"]: item["scenario"] for item in json.loads(source)["items"]}
for item in items:
    steps = ",".join(("S" if st["succeeded"] else "F") + "".join(code[st["verdicts"][n]] for n in INVARIANTS)
                     for st in item["steps"])
    findings = "|".join(
        f'{f["invariant"]}@{f["step"]}:' + ";".join(f"{k}={v[0]}>{v[1]}" for k, v in f["deltas"].items())
        for f in item["findings"]) or "-"
    print("\t".join([item["id"], item["outcome"], str(item["expected_rejections"]), steps, findings,
                     json.dumps(scenarios[item["id"]], separators=(",", ":"))]))
