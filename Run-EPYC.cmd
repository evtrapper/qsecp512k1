@echo off
rem qsecp512k1
rem Copyright (c) 2026 MORFMOD INC
rem SPDX-License-Identifier: MIT

setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "GENERIC=0"
set "PROVIDER=0"
set "Q512_ZEN3=0"
set "Q512_ZEN4=1"
set "PREVIOUS_LIBRARY="
echo Building libqsecp512k1 for Zen 4 and running the library tests.
call verify-windows.cmd
exit /b %errorlevel%
