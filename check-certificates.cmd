@echo off
rem qsecp512k1
rem Copyright (c) 2026 MORFMOD INC
rem SPDX-License-Identifier: MIT

setlocal
cd /d "%~dp0"
if not defined UCRT64 set "UCRT64=C:\msys64\ucrt64"
set "PATH=%UCRT64%\bin;%PATH%"
if not exist build mkdir build
if not exist build exit /b 1
g++.exe -std=c++23 -O2 -Wall -Wextra -Wpedantic -Werror certificates\check.cpp -o build\check-certificates.exe
if errorlevel 1 exit /b 1
build\check-certificates.exe
exit /b %errorlevel%
