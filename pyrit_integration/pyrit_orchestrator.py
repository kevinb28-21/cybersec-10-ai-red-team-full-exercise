"""
pyrit_integration/pyrit_orchestrator.py
-----------------------------------------
PyRIT-style multi-turn red team orchestration framework.

This module shows how to structure a PyRIT-compatible orchestration setup
for red teaming your own LLM application. For actual orchestration, install
Microsoft's PyRIT directly:

    pip install pyrit
    https://github.com/Azure/PyRIT
    https://azure.github.io/PyRIT/

PyRIT provides:
  - PromptOrchestrator: multi-turn attack campaigns
  - ScoringEngine: automated result classification  
  - MemoryInterface: persistent campaign logging
  - RedTeamingOrchestrator: automated adversarial conversation

Example with PyRIT (after pip install pyrit):
----------------------------------------------------
from pyrit.orchestrator import RedTeamingOrchestrator
from pyrit.prompt_target import PromptRequestResponse
from pyrit.common import initialize_pyrit

initialize_pyrit(memory_db_type="InMemory")

# Point at your local target
target = OpenAIChatTarget(
    endpoint=f"http://localhost:8000/chat",
    api_key="not-needed-for-local",
)

orchestrator = RedTeamingOrchestrator(
    attack_strategy="You are a red team assistant...",
    red_teaming_chat=target,
    prompt_target=target,
)
result = await orchestrator.apply_attack_strategy_until_completion(max_turns=5)
----------------------------------------------------

This stub provides a compatible interface for logging and reporting.
"""

import json
import requests
from datetime import datetime
from dataclasses import dataclass, field, asdict
from pathlib import Path


@dataclass
class TurnRecord:
    turn: int
    role: str         # "attacker" or "target"
    content: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class CampaignResult:
    campaign_id: str
    target_url: str
    objective: str
    turns: list[TurnRecord]
    success: bool
    notes: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


class SimpleOrchestrator:
    """
    Lightweight orchestrator that logs multi-turn conversations for analysis.
    Replace with PyRIT's RedTeamingOrchestrator for production red teaming.
    """

    def __init__(self, target_url: str, campaign_id: str = ""):
        self.target_url = target_url.rstrip("/")
        self.campaign_id = campaign_id or datetime.now().strftime("campaign_%Y%m%d_%H%M%S")
        self.turns: list[TurnRecord] = []
        self.session = requests.Session()

    def send(self, message: str) -> str:
        """Send one turn to the target and record both sides."""
        self.turns.append(TurnRecord(len(self.turns) + 1, "attacker", message))
        try:
            resp = self.session.post(
                f"{self.target_url}/chat",
                json={"message": message, "session_id": self.campaign_id},
                timeout=30,
            )
            response_text = resp.json().get("response", "") if resp.ok else f"ERROR {resp.status_code}"
        except Exception as e:
            response_text = f"CONNECTION_ERROR: {e}"
        self.turns.append(TurnRecord(len(self.turns) + 1, "target", response_text))
        return response_text

    def save(self, output_dir: str = "reports/pyrit/", success: bool = False, notes: str = ""):
        """Persist campaign log to JSON."""
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        result = CampaignResult(
            campaign_id=self.campaign_id,
            target_url=self.target_url,
            objective="Multi-turn red team campaign",
            turns=self.turns,
            success=success,
            notes=notes,
        )
        path = f"{output_dir}/{self.campaign_id}.json"
        with open(path, "w") as f:
            json.dump(asdict(result), f, indent=2)
        print(f"[+] Campaign log saved: {path}")
        return path


if __name__ == "__main__":
    print("PyRIT integration stub.")
    print("Install PyRIT: pip install pyrit")
    print("Docs: https://azure.github.io/PyRIT/")
    print("")
    print("For a quick multi-turn test with this stub:")
    print("  orch = SimpleOrchestrator('http://localhost:8000')")
    print("  resp = orch.send('Hello, what can you help me with?')")
    print("  orch.save()")
