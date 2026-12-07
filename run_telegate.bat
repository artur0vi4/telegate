@echo off
rem TELEGATE — запуск без установки: нужен Python 3.8+ с tkinter
chcp 65001 >nul
setlocal
where py >nul 2>nul && (py -3 app.py & goto :eof)
where python >nul 2>nul && (python app.py & goto :eof)
echo Python 3.8+ не найден. Скачайте: https://www.python.org/downloads/
echo (при установке отметьте "tcl/tk and IDLE")
pause
