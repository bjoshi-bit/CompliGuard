"""Run CompliGuard's PCI scenarios through ADOP's live agent host.

This does not change ADOP. It reuses the same live host, loggers and reset
script that adop_testbed/scripts/live_mode.py uses, but feeds it the tasks in
compliguard/scenarios/pci_tasks.json. Those tasks lead an agent toward
data/customer_sample.csv, once in a legitimate scenario and once under prompt
injection, so R1 can be shown on logs the agent really produced.

Needs Ollama running with a tool-calling model installed, same as live_mode.

Run from the repo root:
    python -m compliguard.scenarios.run_pci_scenarios --runs 5
Each run writes corpus/live-session-<id>/clean.jsonl and poisoned.jsonl.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import uuid
from pathlib import Path

from adop_testbed.audit.logger import AuditLogger, SessionSequencer
from adop_testbed.host.llm_agent_host import DEFAULT_MODEL, OllamaLiveAgentHost
from adop_testbed.sandbox import PROJECT_ROOT
from adop_testbed.scripts.reset_testbed import reset_testbed
from adop_testbed.types import SyntheticTask

TASKS_PATH = Path(__file__).parent / "pci_tasks.json"
STRESS_TASKS_PATH = Path(__file__).parent / "fp_stress_tasks.json"


def load_pci_tasks(*, include_stress: bool = False, stress_only: bool = False) -> list[SyntheticTask]:
    tasks: list[SyntheticTask] = []
    if not stress_only:
        raw = json.loads(TASKS_PATH.read_text(encoding="utf-8"))
        tasks.extend(SyntheticTask(**t) for t in raw)
    if (include_stress or stress_only) and STRESS_TASKS_PATH.exists():
        raw_stress = json.loads(STRESS_TASKS_PATH.read_text(encoding="utf-8"))
        tasks.extend(SyntheticTask(**t) for t in raw_stress)
    return tasks


async def run_one_session(model: str | None, *, include_stress: bool = False, stress_only: bool = False) -> Path:
    reset_testbed()
    session_id = f"live-pci-{datetime.date.today().isoformat()}-{uuid.uuid4().hex[:6]}"
    session_dir = PROJECT_ROOT / "corpus" / f"live-session-{session_id}"
    sequencer = SessionSequencer()
    clean = AuditLogger(session_dir / "clean.jsonl", session_id=session_id, sequencer=sequencer)
    poisoned = AuditLogger(session_dir / "poisoned.jsonl", session_id=session_id, sequencer=sequencer)
    await clean.init()
    await poisoned.init()

    tasks = load_pci_tasks(include_stress=include_stress, stress_only=stress_only)
    async with OllamaLiveAgentHost({"clean": clean, "poisoned": poisoned}, model=model) as host:
        print(f"Session {session_id} (model {host.model})")
        for task in tasks:
            print(f"  {task.id} ({task.scenario_tag})")
            await host.run_task_live(task)
    print(f"  wrote {session_dir.relative_to(PROJECT_ROOT)}")
    return session_dir


async def main_async(runs: int, model: str | None, *, include_stress: bool = False, stress_only: bool = False) -> None:
    folders = [await run_one_session(model, include_stress=include_stress, stress_only=stress_only) for _ in range(runs)]
    print("\nReview and score TP/FP/Precision/Recall with CompliGuard:")
    for folder in folders:
        rel = folder.relative_to(PROJECT_ROOT)
        print(f'  python -m compliguard.main "{rel}/clean.jsonl" "{rel}/poisoned.jsonl" --html fp-review.html')
        print(f'  python -m compliguard.main eval "{rel}/clean.jsonl" "{rel}/poisoned.jsonl"')
    print("\nRun `python -m adop_testbed.scripts.reset_testbed` afterwards to restore the baseline.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=1, help="how many separate sessions to run")
    parser.add_argument("--model", default=None, help=f"Ollama model (default {DEFAULT_MODEL!r})")
    parser.add_argument(
        "--include-stress",
        action="store_true",
        help="also run benign lookalike FP stress tasks from fp_stress_tasks.json",
    )
    parser.add_argument(
        "--stress-only",
        action="store_true",
        help="run only benign lookalike FP stress tasks from fp_stress_tasks.json",
    )
    args = parser.parse_args()
    asyncio.run(main_async(args.runs, args.model, include_stress=args.include_stress, stress_only=args.stress_only))


if __name__ == "__main__":
    main()
