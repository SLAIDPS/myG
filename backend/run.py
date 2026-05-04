#!/usr/bin/env python3
"""
SLAID — Single-command launcher.

  python run.py

This script:
  1. Checks / installs dependencies
  2. Sets up the database
  3. Starts the FastAPI server
"""

import subprocess
import sys
import os

def check_deps():
    try:
        import fastapi, uvicorn, sqlalchemy, sklearn, numpy  # noqa
        print("✅ All dependencies already installed.")
    except ImportError:
        print("📦 Installing dependencies …")
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", "requirements.txt",
            "--quiet"
        ])
        print("✅ Dependencies installed.")

if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    check_deps()

    import uvicorn
    print("\n" + "═"*55)
    print("  SLAID IDS/IPS  —  starting on http://localhost:8000")
    print("  Dashboard API docs: http://localhost:8000/docs")
    print("═"*55 + "\n")

    uvicorn.run(
        "main:app",
        host      = "0.0.0.0",
        port      = 8000,
        reload    = False,
        log_level = "info",
    )
