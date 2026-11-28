@echo off
REM Starts the SiteScan website on http://127.0.0.1:5000
cd /d "%~dp0"
if not exist .venv (
  python -m venv .venv
  call .venv\Scripts\activate.bat
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate.bat
)
echo.
echo SiteScan running at http://127.0.0.1:5000  (press Ctrl+C to stop)
waitress-serve --listen=127.0.0.1:5000 --call sitescan.web:create_app
