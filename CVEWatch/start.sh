#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
. .venv/bin/activate
if [ ! -f .venv/.cvewatch-deps ] || [ requirements.txt -nt .venv/.cvewatch-deps ]; then
  python -m pip install -r requirements.txt
  touch .venv/.cvewatch-deps
fi
if [ ! -f .env ]; then (umask 077; cp .env.example .env); fi
printf '\nCVEWatch: http://127.0.0.1:8000\nKeep this terminal open for automatic checks.\n\n'
exec python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
