@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
    set "PY=py -3"
) else (
    where python >nul 2>nul
    if errorlevel 1 (
        echo Python 3.10 or newer is required. Install it from python.org.
        pause
        exit /b 1
    )
    set "PY=python"
)
echo This will install or update PyInstaller from PyPI and build a standalone executable.
choice /m "Continue"
if errorlevel 2 exit /b 0
%PY% -m pip install --upgrade pyinstaller
if errorlevel 1 goto :fail
%PY% -m unittest -v test_isw.py
if errorlevel 1 goto :fail
%PY% -m PyInstaller --noconfirm --clean --onefile --name IndiaSocialWatch __main__.py
if errorlevel 1 goto :fail
echo.
echo Standalone file: %CD%\dist\IndiaSocialWatch.exe
pause
exit /b 0
:fail
echo Build failed. Review the output above.
pause
exit /b 1
