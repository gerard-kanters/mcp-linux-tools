#!/bin/sh
export PYTHONPATH="/opt/mcp/venv/lib/python3.13/site-packages"
exec /opt/mcp/venv/bin/python -m pytest /opt/mcp/tests/ -v "$@"
