@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo The project environment is missing.
  echo Run: python -m venv .venv
  echo Then: .venv\Scripts\python.exe -m pip install -e ".[dev]"
  pause
  exit /b 1
)
".venv\Scripts\python.exe" run_gui.py %*

