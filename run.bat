@echo off
setlocal
REM -- myproxy launcher for Windows ----------------------------------------
REM Usage:
REM   run.bat                proxy 8080, console 8000
REM   run.bat 8098 8008      proxy 8098, console 8008 (the demo guide's ports)
REM MYPROXY_PROXY_PORT / MYPROXY_API_PORT environment variables also work.
REM Creates .venv the first time, installs dependencies, then starts.
REM Both ports are checked BEFORE the venv/pip work
REM (you used to wait for the whole install and only then got "port busy"),
REM and the check matches ANY bind address - 127.0.0.1, 0.0.0.0, [::], [::1]
REM and specific LAN IPs like 192.168.1.5:8080 - instead of only three
REM hardcoded prefixes.

cd /d "%~dp0"

if not "%~1"=="" set "MYPROXY_PROXY_PORT=%~1"
if not "%~2"=="" set "MYPROXY_API_PORT=%~2"
if not defined MYPROXY_PROXY_PORT set "MYPROXY_PROXY_PORT=8080"
if not defined MYPROXY_API_PORT set "MYPROXY_API_PORT=8000"

call :checkport %MYPROXY_PROXY_PORT% Proxy
if errorlevel 1 goto busy
call :checkport %MYPROXY_API_PORT% Console
if errorlevel 1 goto busy

where python >nul 2>nul
if errorlevel 1 (
    echo ERROR: Python was not found. Install Python 3.11 or newer from python.org
    echo        and tick "Add python.exe to PATH" during setup.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo ERROR: could not create the virtual environment.
        pause
        exit /b 1
    )
)
set "PY=.venv\Scripts\python.exe"

echo Installing dependencies...
"%PY%" -m pip install -q --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo ERROR: dependency install failed - check your internet connection.
    pause
    exit /b 1
)

echo.
echo ================================================
echo  Proxy  : 127.0.0.1:%MYPROXY_PROXY_PORT%   (set this in the test browser)
echo  Console: http://127.0.0.1:%MYPROXY_API_PORT%   (open this)
echo ================================================
echo  The proxy port is not a web page - open only the Console link.
echo.

"%PY%" -m backend.main
pause
exit /b 0

:checkport
REM %1 = port, %2 = label. Returns errorlevel 1 if something is LISTENING on it.
REM D8: one catch-all pattern - ":PORT " followed by LISTENING matches ANY
REM bind address (127.0.0.1, 0.0.0.0, [::], [::1], and specific LAN IPs).
REM Safe against suffix ports: ":8080 " cannot match inside ":18080 " because
REM the colon must sit directly before the digits. LISTENING-only keeps
REM outbound ESTABLISHED remote ports out of the match.
set "BUSY_PID="
for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R /C:":%1 .*LISTENING"') do (
    if not defined BUSY_PID set "BUSY_PID=%%P"
)
if defined BUSY_PID (
    set "BUSY_PORT=%1"
    set "BUSY_LABEL=%2"
    exit /b 1
)
exit /b 0

:busy
echo.
echo ERROR: %BUSY_LABEL% port %BUSY_PORT% is already in use by process ID %BUSY_PID%:
tasklist /FI "PID eq %BUSY_PID%" /FO TABLE /NH
echo.
echo  Resolve it in one of these ways:
echo   1. Start myproxy on other ports:   run.bat 8098 8008
echo   2. Close that program, or end it:  taskkill /PID %BUSY_PID% /F
echo      If it is python.exe, it is most likely an older myproxy still running.
echo.
pause
exit /b 1
