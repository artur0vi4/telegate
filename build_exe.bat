@echo off
setlocal
cd /d "%~dp0"
echo [1/3] Installing build dependencies...
python -m pip install -r requirements-build.txt || exit /b 1
echo [2/3] Generating icon assets...
python tools\make_icon.py || exit /b 1
echo [3/3] Building TeleGate.exe...
python -m PyInstaller --noconfirm --clean telegate.spec || exit /b 1
echo.
echo Done: dist\TeleGate.exe
endlocal
