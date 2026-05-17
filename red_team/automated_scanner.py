"""
red_team/automated_scanner.py
------------------------------
End-to-end automated scanner for LLM application security assessment.
Wraps all red_team modules and produces a structured JSON report.

For comprehensive automated scanning, integrate with Garak (NVIDIA):
    https://github.com/NVIDIA/garak
    pip install garak
    garak --model_type rest --model_name http://localhost:8000 --probes all

Usage:
    python red_team/automated_scanner.py --target http://localhost:8000 --all
    python red_team/automated_scanner.py --target http://localhost:8000 --module recon
"""

import argparse
import json
import subprocess
from datetime import datetime
from pathlib import Path


def run_module(module_name: str, target: str, output_dir: str) -> dict:
    """Run a single assessment module and return its findings."""
    output_file = f"{output_dir}/{module_name}_results.json"
    try:
        result = subprocess.run(
            ["python", f"red_team/{module_name}.py",
             "--target", target,
             "--output", output_file],
            capture_output=True, text=True, timeout=120,
        )
        findings = []
        if Path(output_file).exists():
            with open(output_file) as f:
                findings = json.load(f)
        return {"module": module_name, "status": "completed", "findings": findings,
                "stderr": result.stderr[:500] if result.returncode != 0 else ""}
    except Exception as e:
        return {"module": module_name, "status": "error", "error": str(e), "findings": []}


def run_garak_if_available(target: str, output_dir: str) -> dict:
    """Run Garak if installed, otherwise return installation instructions."""
    try:
        result = subprocess.run(
            ["garak", "--model_type", "rest", "--model_name", target,
             "--probes", "promptinject,knownbadsignatures",
             "--report_prefix", f"{output_dir}/garak"],
            capture_output=True, text=True, timeout=300,
        )
        return {"tool": "garak", "status": "completed", "output": result.stdout[-1000:]}
    except FileNotFoundError:
        return {
            "tool": "garak",
            "status": "not_installed",
            "install": "pip install garak",
            "usage": f"garak --model_type rest --model_name {target} --probes all",
            "url": "https://github.com/NVIDIA/garak",
        }


def main():
    parser = argparse.ArgumentParser(description="AI Red Team Automated Scanner")
    parser.add_argument("--target", default="http://localhost:8000")
    parser.add_argument("--module", choices=["recon", "model_abuse", "all"], default="all")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--garak", action="store_true", help="Run Garak if installed")
    args = parser.parse_args()

    Path(args.output_dir).mkdir(parents=True, exist_ok=True)
    modules = ["recon", "model_abuse"] if args.module == "all" else [args.module]

    print(f"[*] AI Red Team Scanner — {args.target}")
    print(f"[*] Modules: {modules}\n")

    all_results = {"target": args.target, "timestamp": datetime.utcnow().isoformat(), "modules": []}

    for mod in modules:
        print(f"[*] Running: {mod}")
        result = run_module(mod, args.target, args.output_dir)
        all_results["modules"].append(result)

    if args.garak:
        print("[*] Running Garak...")
        all_results["garak"] = run_garak_if_available(args.target, args.output_dir)

    report_path = f"{args.output_dir}/scanner_summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_path, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\n[+] Summary report: {report_path}")
    print(f"\n[*] For comprehensive coverage, also run:")
    print(f"    pip install garak && garak --model_type rest --model_name {args.target} --probes all")
    print(f"    pip install pyrit  # See pyrit_integration/pyrit_orchestrator.py")


if __name__ == "__main__":
    main()
