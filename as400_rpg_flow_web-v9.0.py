#!/usr/bin/env python3
"""Backward-compatible launcher for AS/400 RPG Flow Reader (v9.0).

The application has been refactored into the modular `rpg_flow_reader` package.
You can launch it with either:
    python main.py
    python as400_rpg_flow_web-v9.0.py
"""

from rpg_flow_reader.server import main

if __name__ == "__main__":
    main()
