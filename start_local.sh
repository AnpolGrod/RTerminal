#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export DEV_AUTH=1
export DEV_USER_ID=1000001
export RUN_SCHEDULER=1
export HOST=127.0.0.1
export PORT=5057
python app.py
