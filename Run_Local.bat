@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if not errorlevel 1 (
    python __main__.py
    goto :done
)
where py >nul 2>nul
if not errorlevel 1 (
    py -3 __main__.py
    goto :done
)
echo Python 3.10 or newer could not be found.
echo Install Python from python.org and enable Python on PATH.
:done
pause
