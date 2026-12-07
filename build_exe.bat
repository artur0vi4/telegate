@echo off
rem TELEGATE 1.1 — сборка exe одним PyInstaller (Windows, Python 3.9+)
chcp 65001 >nul
setlocal
where python >nul 2>nul || (echo Python не найден: https://www.python.org/downloads/ & pause & exit /b 1)
python -m pip install --upgrade pyinstaller -r requirements.txt || (echo Не удалось установить зависимости & pause & exit /b 1)
python -m PyInstaller --onefile --windowed --name TeleGate --icon app_icon.ico --add-data "app_icon.ico;." app.py
if exist dist\TeleGate.exe (echo. & echo Готово: dist\TeleGate.exe) else (echo Сборка не удалась — смотрите вывод выше)
pause
