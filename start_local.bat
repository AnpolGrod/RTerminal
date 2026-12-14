@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist .venv (
  py -m venv .venv
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
set DEV_AUTH=1
set DEV_USER_ID=1000001
set RUN_SCHEDULER=1
set HOST=127.0.0.1
set PORT=5057
python app.py
pause
