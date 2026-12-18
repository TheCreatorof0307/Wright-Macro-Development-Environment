#!/usr/bin/env python3
"""
MANTA — The Real World Perception/Gaming Engine
CPU-only, polyglot architecture, software rendering.

Usage:
    cd <manta parent directory>
    python3 -m manta              # Full cognitive pipeline
    python3 -m manta --no-cog     # Without the undisclosed proprietary model connection
    python3 -m manta --seed 42    # Deterministic dungeon
"""

import argparse
import sys
import os

from .game import Game
from .core.config import Config


def main():
    parser = argparse.ArgumentParser(description="MANTA — The Real World Perception/Gaming Engine")
    parser.add_argument("--no-cog", action="store_true",
                        help="Disable the undisclosed proprietary model cognitive pipeline")
    parser.add_argument("--seed", type=int, default=None,
                        help="Dungeon generation seed")
    parser.add_argument("--fps", type=int, default=30,
                        help="Target FPS (default: 30)")
    parser.add_argument("--width", type=int, default=120,
                        help="Terminal width in columns")
    parser.add_argument("--height", type=int, default=40,
                        help="Terminal height in rows")
    parser.add_argument("--debug", action="store_true",
                        help="Enable debug mode")
    args = parser.parse_args()

    # Build config
    config = Config()
    config.window.fps = args.fps
    config.renderer.width = args.width
    config.renderer.height = args.height
    config.engine.debug = args.debug
    config.cognitive.enabled = not args.no_cog

    # Check the undisclosed proprietary model DB
    if config.cognitive.enabled:
        db_path = os.path.expanduser(config.cognitive.db_path)
        if not os.path.exists(db_path):
            print(f"WARNING: the undisclosed proprietary model DB not found at {db_path}")
            print("Running without cognitive pipeline. Use --no-cog to suppress.")
            config.cognitive.enabled = False

    # Start game
    game = Game(config)
    try:
        game.start()
    except Exception as e:
        print(f"\nERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
