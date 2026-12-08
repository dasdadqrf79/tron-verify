@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
if not exist ".venv\tron-verify-ready.txt" (
  .venv\Scripts\python.exe -m pip install .
  if errorlevel 1 goto failed
  echo ready> .venv\tron-verify-ready.txt
)
.venv\Scripts\python.exe -m tronverify serve --open
if errorlevel 1 goto failed
exit /b 0
:failed
echo Could not start TRON Verify. Check that Python 3.12 or newer is installed.
pause
exit /b 1
