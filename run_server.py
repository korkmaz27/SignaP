#!/usr/bin/env python3
"""
SignaP - Log Bütünlük ve Aralık Toplu Doğrulama Platformu
Production & Demonstration Server Launcher.

Zero external pip dependencies.
Runs on https://127.0.0.1:9443
"""
import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from integrity_verifier.run_server import main

if __name__ == "__main__":
    main()
