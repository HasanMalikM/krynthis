import json
import sys
import os
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dotenv import load_dotenv
load_dotenv()

from krynthis.copilot.graph import run_copilot_query
from krynthis.copilot.prompts import REFUSAL


def main():
    cases = json.load(open("eval/test_cases.json"))
    refusal_hits = refusal_total = 0
    grounded_hits = answerable_total = 0
    rows = []

    for i, c in enumerate(cases):
        try:
            r = run_copilot_query(c["question"])
            refused = r["answer"].strip() == REFUSAL
            verified = r["verified"]
            score = round(r["grounding_score"], 2)

            if c["expected_type"] == "unanswerable":
                refusal_total += 1
                ok = refused
                refusal_hits += int(ok)
            else:
                answerable_total += 1
                ok = (not refused) and verified
                grounded_hits += int(ok)

            rows.append((
                c["question"][:55],
                c["expected_type"],
                refused,
                verified,
                score,
                ok,
            ))
        except Exception as e:
            print(f"  [ERROR] case {i+1}: {c['question'][:40]} -> {e}")
            rows.append((
                c["question"][:55],
                c["expected_type"],
                False, False, 0.0, False,
            ))
            if c["expected_type"] == "unanswerable":
                refusal_total += 1
            else:
                answerable_total += 1

        # Pace: 6s between cases → 10 calls/min, safely under Gemini's 15 RPM free tier
        if i < len(cases) - 1:
            time.sleep(6)

    refusal_acc = refusal_hits / refusal_total if refusal_total else 0
    grounded_acc = grounded_hits / answerable_total if answerable_total else 0

    print(f"\nRefusal accuracy:      {refusal_hits}/{refusal_total} = {refusal_acc:.0%}")
    print(f"Grounded answer acc.:  {grounded_hits}/{answerable_total} = {grounded_acc:.0%}\n")

    for q, t, ref, ver, gs, ok in rows:
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] [{t:12}] refused={str(ref):5} verified={str(ver):5} score={gs:.2f}  {q}")

    json.dump({
        "refusal_accuracy": refusal_acc,
        "grounded_accuracy": grounded_acc,
        "total_cases": len(cases),
    }, open("eval/results.json", "w"), indent=2)


if __name__ == "__main__":
    main()
