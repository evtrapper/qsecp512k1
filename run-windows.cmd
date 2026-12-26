@echo off
rem qsecp512k1
rem Copyright (c) 2026 MORFMOD INC
rem SPDX-License-Identifier: MIT

setlocal
cd /d "%~dp0"
if not defined UCRT64 set "UCRT64=C:\msys64\ucrt64"
set "PATH=%UCRT64%\bin;%PATH%"
set "APP=build"
if not exist "%APP%\tests.exe" (
    echo Build the library first with verify-windows.cmd
    exit /b 1
)
"%APP%\PEM-test.exe"
if errorlevel 1 exit /b 1
"%APP%\sec_checks.exe"
if errorlevel 1 exit /b 1
"%APP%\sec_checks.exe" --require-sec1
if not "%errorlevel%"=="2" exit /b 1
for %%A in (example example-static fixed_tests scalar_tests keygen_tests projective_tests integration integration-static) do (
    "%APP%\%%A.exe"
    if errorlevel 1 exit /b 1
)
if defined PREVIOUS_LIBRARY (
    "%APP%\interop.exe" "%PREVIOUS_LIBRARY%" "%CD%\%APP%\libqsecp512k1.dll"
    if errorlevel 1 exit /b 1
)
"%APP%\verify.exe" --replay
if errorlevel 1 exit /b 1
"%APP%\signatures.exe"
if errorlevel 1 exit /b 1
"%APP%\signatures.exe" --verify sample\public.bin sample\message.txt sample\signature.der
if errorlevel 1 exit /b 1
"%APP%\signatures.exe" --schnorr-verify schnorr-sample\xonly.bin schnorr-sample\message.txt schnorr-sample\signature.bin
if errorlevel 1 exit /b 1
"%APP%\signatures.exe" --schnorr-verify-v4 reference\legacy\xonly.bin reference\legacy\message.txt reference\legacy\signature.bin
if errorlevel 1 exit /b 1
for %%D in (sample cli-sample) do (
    "%APP%\signatures.exe" --verify-pem %%D\public.pem %%D\message.txt %%D\signature.der
    if errorlevel 1 exit /b 1
)
"%APP%\tests.exe"
if errorlevel 1 exit /b 1
"%APP%\benchmark.exe" > benchmark-windows.csv
if errorlevel 1 exit /b 1
type benchmark-windows.csv
echo PASS  Windows tests complete. Results saved to benchmark-windows.csv
exit /b 0
