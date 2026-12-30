@echo off
setlocal
title Install LEAS
set "SYS=%SystemRoot%\System32"
set "BASE=%LOCALAPPDATA%\LEAS"
if defined LEAS_HOME set "BASE=%LEAS_HOME%"
set "URL=https://www.nuget.org/api/v2/package/python/3.12.10"
set "SUM=0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8"
set "NEW=%BASE%\python-new"

if defined LEAS_AGENT (
  echo AI agents cannot install LEAS. A person must run the installer.
  exit /b 1
)
if exist "%BASE%\python\python.exe" goto run
echo Getting a private copy of Python for LEAS (15 MB) ...
if exist "%NEW%" rmdir /s /q "%NEW%"
mkdir "%NEW%" || goto failed
"%SYS%\curl.exe" --fail --silent --show-error --location --proto =https --proto-redir =https --output "%NEW%\python.zip" "%URL%" || goto failed
"%SYS%\certutil.exe" -hashfile "%NEW%\python.zip" SHA256 | "%SYS%\findstr.exe" /i /x "%SUM%" >nul
if errorlevel 1 (
  echo The download does not match its known checksum. It was not used.
  goto failed
)
"%SYS%\tar.exe" -xf "%NEW%\python.zip" -C "%NEW%" tools || goto failed
move "%NEW%\tools" "%BASE%\python" >nul || goto failed
"%BASE%\python\python.exe" -I -m compileall -q "%BASE%\python\Lib" >nul 2>nul
rmdir /s /q "%NEW%"

:run
"%BASE%\python\python.exe" -I -B "%~dp0install.py" %*
if errorlevel 1 goto failed
if not defined LEAS_QUIET pause
exit /b 0

:failed
echo.
echo LEAS was not installed. Check your internet connection and the message above, then try again.
if not defined LEAS_QUIET pause
exit /b 1
