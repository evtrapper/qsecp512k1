@echo off
rem qsecp512k1
rem Copyright (c) 2026 MORFMOD INC
rem SPDX-License-Identifier: MIT

setlocal
cd /d "%~dp0"
call check-certificates.cmd
if errorlevel 1 exit /b 1
if not defined UCRT64 set "UCRT64=C:\msys64\ucrt64"
set "PATH=%UCRT64%\bin;%PATH%"
set "CXX=%UCRT64%\bin\g++.exe"
if not exist "%CXX%" (
    echo Install MSYS2 UCRT64 GCC or set UCRT64. See README.txt
    exit /b 1
)
if not exist "%UCRT64%\include\openssl\evp.h" (
    echo Install the MSYS2 UCRT64 OpenSSL package. See README.txt
    exit /b 1
)
"%UCRT64%\bin\openssl.exe" ecparam -in qsecp512k1.pem -check -noout
if errorlevel 1 (
    echo The selected OpenSSL installation could not validate the supplied explicit curve.
    echo Use an OpenSSL build with explicit curve support. See README.txt.
    exit /b 1
)
if not exist build mkdir build
set "PUBLIC_LIBS="
set "TARGET=-march=x86-64-v3 -mtune=znver3"
if "%Q512_ZEN3%"=="1" set "TARGET=-march=znver3 -mtune=znver3"
if "%Q512_ZEN4%"=="1" if not "%GENERIC%"=="1" (
    set "TARGET=-march=znver4 -mtune=znver4 -mprefer-vector-width=256 -DQ512_GMP_PUBLIC -DQ512_WINDOW_BITS=13"
    set "PUBLIC_LIBS=-lgmp"
)
if "%GENERIC%"=="1" set "TARGET="
set "FLAGS=-std=c++23 -O3 -funroll-loops %TARGET% -pthread -Wall -Wextra -Wpedantic -Werror"
if "%PROVIDER%"=="1" set "FLAGS=%FLAGS% -DCURVE512_NO_TABLES -DCURVE512_EVP_ONLY"
"%CXX%" %FLAGS% -c curve512.cpp -o build\core.o
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% -c libqsecp512k1.cpp -o build\api.o
if errorlevel 1 exit /b 1
"%UCRT64%\bin\ar.exe" rcs build\libqsecp512k1.a build\core.o build\api.o
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% -DLIBQSECP512K1_BUILD -shared libqsecp512k1.cpp build\core.o -lcrypto %PUBLIC_LIBS% -Wl,--out-implib,build/libqsecp512k1.dll.a -o build\libqsecp512k1.dll
if errorlevel 1 exit /b 1
"%UCRT64%\bin\gcc.exe" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -DLIBQSECP512K1_SHARED example.c build\libqsecp512k1.dll.a -o build\example.exe
if errorlevel 1 exit /b 1
"%UCRT64%\bin\gcc.exe" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -c example.c -o build\example-static.o
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% build\example-static.o build\libqsecp512k1.a -lcrypto %PUBLIC_LIBS% -o build\example-static.exe
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% -DLIBQSECP512K1_SHARED integration.cpp build\libqsecp512k1.dll.a -lcrypto %PUBLIC_LIBS% -o build\integration.exe
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% integration.cpp build\libqsecp512k1.a -lcrypto %PUBLIC_LIBS% -o build\integration-static.exe
if errorlevel 1 exit /b 1
"%CXX%" %FLAGS% interop.cpp -o build\interop.exe
if errorlevel 1 exit /b 1
for %%A in (sec_checks PEM-test verify signatures tests benchmark fixed_tests projective_tests scalar_tests keygen_tests) do (
    "%CXX%" %FLAGS% %%A.cpp build\libqsecp512k1.a -lcrypto %PUBLIC_LIBS% -o build\%%A.exe
    if errorlevel 1 exit /b 1
)
for %%D in (sample cli-sample) do (
    "%UCRT64%\bin\openssl.exe" dgst -sha512 -verify %%D\public.pem -signature %%D\signature.der %%D\message.txt
    if errorlevel 1 exit /b 1
)
call run-windows.cmd
exit /b %errorlevel%
