#!/usr/bin/env python3
"""
Manta-Ray Headless Simulation Runner - Continuous Sensory Grounding Engine.

Runs the Manta-Ray ECS world simulation in headless background mode, feeding
real-time physical and agent perceptions into the undisclosed proprietary model's Neural Cognitive
Cloud through the governed MCP channel (MCPCognitiveBridge).

Every verified perception cycle appends a witnessed-evidence entry to a
local JSONL simulation ledger. the undisclosed proprietary model's developmental state is never
written directly: the MCP bridge is the only path into the undisclosed proprietary model, and the
SQLite fallback publisher is explicitly disabled (RULES.md Mandate 5).

Usage:
    python3 manta/headless_sim.py --interval 0.8 --max-ticks 4000
    python3 manta/headless_sim.py --interval 1.0 --status-every 20
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import random
import signal
import sys
import time
from datetime import datetime

# Ensure repository paths are on sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
LOCAL_PKGS = os.path.expanduser("~/.local/lib/python3.14/site-packages")
if os.path.exists(LOCAL_PKGS) and LOCAL_PKGS not in sys.path:
    sys.path.insert(0, LOCAL_PKGS)

# Imports follow the sys.path bootstrap above; the runner is executed as a
# standalone script, not imported as a module.
from manta.ecs.entity import (  # noqa: E402
    World, Transform, Velocity, Agent, Perception, BehaviorState,
)
from manta.cognitive.feedback_loop import ModelCognitiveState  # noqa: E402
from manta.cognitive.mcp_integration import MCPCognitiveBridge  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [MANTA-SIM] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("manta_sim")

DEFAULT_LEDGER = os.path.join(
    os.path.expanduser("~"), ".local", "share", "manta", "evidence_ledger.jsonl")


class HeadlessMantaSimulator:
    """
    Lightweight, CPU-bounded continuous Manta-Ray simulation loop.
    Runs ECS world updates and cognitive exchange at controlled frequency.
    """

    def __init__(
        self,
        ledger_path: str = "",
        tick_interval: float = 0.8,
        batch_size: int = 3,
        status_every: int = 25,
    ):
        self.ledger_path = (
            ledger_path or os.environ.get("MANTA_SIM_LEDGER") or DEFAULT_LEDGER)
        os.makedirs(os.path.dirname(self.ledger_path) or ".", exist_ok=True)
        self.tick_interval = max(0.1, tick_interval)
        self.batch_size = max(1, min(10, batch_size))
        self.status_every = max(1, status_every)

        self.running = False
        self.tick_count = 0
        self.facts_published_total = 0
        self.witnessed_evidence_total = 0

        # Initialize ECS World
        self.world = World(cell_size=20)
        self._spawn_initial_entities()

        # Initialize Cognitive Bridge
        self.bridge = MCPCognitiveBridge(max_world_entities=250)
        self._init_bridge()

    def _spawn_initial_entities(self):
        """Populate initial ECS world with agents and sensory points."""
        roles = ["explorer", "forager", "sentinel", "synthesizer", "navigator"]
        for i in range(5):
            e = self.world.create_entity()
            e.add(Transform(x=float(10 + i * 15), y=float(10 + (i % 2) * 20), z=0.0))
            e.add(Velocity(vx=random.uniform(-1.0, 1.0), vy=random.uniform(-1.0, 1.0), vz=0.0))
            e.add(Agent(identity=f"manta-agent-{i}", intelligence=0.6 + i * 0.08))
            e.add(Perception(range_vision=25.0))
            e.add(BehaviorState(state=roles[i]))

    def _init_bridge(self):
        """Connect the governed MCP channel; never fall back to direct SQLite.

        MCPFactPublisher would otherwise instantiate NCCFactPublisher, which
        writes straight into the undisclosed proprietary model's database whenever MCP is unavailable.
        Disabling that fallback keeps every fact on the governed path, and the
        runner refuses to start rather than bypass the undisclosed proprietary model's governance
        proxy (RULES.md Mandate 5).
        """
        self.bridge.mcp_publisher._fallback_publisher = None
        try:
            if self.bridge.connect():
                log.info("MCP Cognitive Bridge connected to governed the undisclosed proprietary model MCP")
                return
        except Exception as e:
            log.warning(f"MCP bridge connection error: {e}")
        raise RuntimeError("the undisclosed proprietary model MCP bridge unavailable; refusing to run ungoverned")

    def _step_ecs(self, dt: float):
        """Step ECS physics and agent positions within bounded boundaries."""
        for eid, entity in self.world.entities.items():
            if entity.has("transform") and entity.has("velocity"):
                t = entity.get("transform")
                v = entity.get("velocity")
                t.x = max(0.0, min(200.0, t.x + v.vx * dt))
                t.y = max(0.0, min(200.0, t.y + v.vy * dt))
                # Bounce on boundary
                if t.x <= 0.0 or t.x >= 200.0:
                    v.vx = -v.vx
                if t.y <= 0.0 or t.y >= 200.0:
                    v.vy = -v.vy

    def _generate_npc_actions(self) -> list[dict]:
        """Synthesize agent actions and empirical outcomes for this tick."""
        actions = []
        action_types = ["cooperate", "explore", "forage", "synthesize", "navigate", "adapt"]

        agent_ids = [str(eid) for eid, e in self.world.entities.items() if e.has("agent")]
        if not agent_ids:
            return actions

        selected = random.sample(agent_ids, min(len(agent_ids), self.batch_size))
        for npc_id in selected:
            entity = self.world.entities.get(int(npc_id))
            pos = entity.get("transform") if entity and entity.has("transform") else None
            pos_str = f"({pos.x:.1f},{pos.y:.1f})" if pos else "(0,0)"
            act = random.choice(action_types)
            success = random.random() > 0.15  # 85% success rate
            reward = random.uniform(0.2, 0.75) if success else random.uniform(-0.3, 0.0)
            actions.append({
                "npc_id": npc_id,
                "action": f"{act} at {pos_str} [t={self.tick_count}]",
                "success": success,
                "reward": round(reward, 3),
            })
        return actions

    def _generate_world_events(self) -> list[dict]:
        """Generate occasional dynamic environmental stimuli."""
        events = []
        if random.random() < 0.35:
            event_types = ["crystal_spawned", "gravity_anomaly", "terrain_resonance", "agent_convergence"]
            evt = random.choice(event_types)
            events.append({"type": f"{evt}_t{self.tick_count}", "tick": self.tick_count})
        return events

    def _record_witnessed_evidence(self, facts_count: int, sample_action: dict):
        """Append one witnessed-evidence entry to the local JSONL ledger.

        This is a local simulation journal only. It carries no stage level and
        never touches the undisclosed proprietary model's developmental tables; the governed MCP bridge
        above is the sole channel into the undisclosed proprietary model.
        """
        try:
            entry = {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "source": "witnessed",
                "domain": "manta_simulation",
                "capability": "sensory_grounding",
                "tick": self.tick_count,
                "facts": facts_count,
                "agent": sample_action.get("npc_id"),
                "action": sample_action.get("action"),
                "reward": sample_action.get("reward"),
                "weight": 1.0,
            }
            with open(self.ledger_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
            self.witnessed_evidence_total += 1
        except OSError as e:
            log.warning(f"Failed to append witnessed ledger entry: {e}")

    def _get_ledger_status(self) -> dict:
        """Summarize the local witnessed-evidence ledger."""
        rows, weighted = 0, 0.0
        try:
            with open(self.ledger_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    rows += 1
                    weighted += float(entry.get("weight", 1.0))
        except FileNotFoundError:
            pass
        except OSError as e:
            log.warning(f"Failed to read witnessed ledger: {e}")
        return {"ledger_rows": rows, "ledger_weighted": round(weighted, 1),
                "ledger_path": self.ledger_path}

    def run(self, max_ticks: int = 0):
        """Main simulation execution loop."""
        self.running = True
        log.info(f"Starting Manta-Ray headless simulation loop (interval={self.tick_interval}s, batch={self.batch_size})")

        # Initial status
        init_status = self._get_ledger_status()
        log.info(
            f"Local witnessed ledger: {init_status['ledger_rows']} rows "
            f"({init_status['ledger_weighted']} weighted) at {init_status['ledger_path']}"
        )

        try:
            while self.running:
                t0 = time.perf_counter()
                self.tick_count += 1

                # 1. Step ECS physics
                self._step_ecs(self.tick_interval)

                # 2. Generate actions & events
                npc_actions = self._generate_npc_actions()
                world_events = self._generate_world_events()

                # 3. Read current cognitive state
                cognitive = ModelCognitiveState(
                    mood=min(1.0, max(-1.0, math.sin(self.tick_count * 0.05) * 0.4 + 0.3)),
                    curiosity=0.75,
                    stress=0.15,
                    social_engagement=0.6,
                    moral_alignment=0.8,
                )

                # 4. Execute bidirectional feedback cycle via governed MCP
                result = self.bridge.full_cycle(
                    world=self.world,
                    tick=self.tick_count,
                    npc_actions=npc_actions,
                    world_events=world_events,
                    cognitive=cognitive,
                )

                facts = result.get("facts_published", 0)
                self.facts_published_total += facts

                # 5. Journal empirical 'witnessed' evidence locally
                if facts > 0 and npc_actions:
                    self._record_witnessed_evidence(facts, npc_actions[0])

                # 6. Periodic telemetry
                if self.tick_count % self.status_every == 0:
                    status = self._get_ledger_status()
                    log.info(
                        f"Tick {self.tick_count:04d} | Facts: +{facts} (Tot: {self.facts_published_total}) | "
                        f"Witnessed Rows: +{self.witnessed_evidence_total} | "
                        f"Ledger: {status['ledger_rows']} rows ({status['ledger_weighted']} weighted)"
                    )

                # 7. Check max ticks
                if 0 < max_ticks <= self.tick_count:
                    log.info(f"Target tick limit ({max_ticks}) reached. Exiting cleanly.")
                    break

                # Sleep remaining time to preserve CPU budget
                elapsed = time.perf_counter() - t0
                sleep_sec = max(0.01, self.tick_interval - elapsed)
                time.sleep(sleep_sec)

        except KeyboardInterrupt:
            log.info("Interrupt signal received; shutting down simulation loop...")
        finally:
            self.stop()

    def stop(self):
        """Clean resource shutdown."""
        self.running = False
        if hasattr(self, "bridge") and self.bridge:
            try:
                self.bridge.close()
            except Exception:
                pass
        log.info(
            f"Simulation stopped at tick {self.tick_count}. "
            f"Total facts published: {self.facts_published_total}, "
            f"witnessed ledger entries: {self.witnessed_evidence_total}."
        )


def main():
    parser = argparse.ArgumentParser(description="MANTA Headless Sensory Grounding Simulation Runner")
    parser.add_argument("--interval", type=float, default=0.8, help="Interval between ticks in seconds (default: 0.8)")
    parser.add_argument("--max-ticks", type=int, default=0, help="Maximum ticks to run (0 = infinite, default: 0)")
    parser.add_argument("--batch-size", type=int, default=3, help="NPC actions generated per tick (default: 3)")
    parser.add_argument("--status-every", type=int, default=25, help="Status logging frequency in ticks (default: 25)")
    parser.add_argument("--ledger-path", type=str, default="", help="Path to the local witnessed-evidence JSONL ledger")
    args = parser.parse_args()

    sim = HeadlessMantaSimulator(
        ledger_path=args.ledger_path,
        tick_interval=args.interval,
        batch_size=args.batch_size,
        status_every=args.status_every,
    )

    def sig_handler(signum, frame):
        log.info(f"Received signal {signum}, initiating graceful stop...")
        sim.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    sim.run(max_ticks=args.max_ticks)


if __name__ == "__main__":
    main()
