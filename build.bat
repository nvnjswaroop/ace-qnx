@echo off
rem ACE build for QNX SDP 8.0 on Windows (no make required).
rem Usage: build.bat            -> ace_server.exe + ace_client.exe
rem        build.bat selftest   -> host-side crypto vectors

set QNX_ROOT=C:\Users\JYOTHI\qnx800
if not exist "%QNX_ROOT%\qnxsdp-env.bat" (
    echo ERROR: %QNX_ROOT%\qnxsdp-env.bat not found
    exit /b 1
)
call "%QNX_ROOT%\qnxsdp-env.bat" >nul 2>&1

if /I "%1"=="selftest" (
    echo [1/1] crypto selftest
    qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o crypto_selftest.exe crypto.c crypto_selftest.c || goto fail
    echo BUILD OK
    exit /b 0
)

echo [1/2] ace_server
qcc -Vgcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_server.exe server.c crypto.c || goto fail
echo [2/2] ace_client
qcc -Vgcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_client.exe client.c crypto.c || goto fail
echo BUILD OK
exit /b 0

:fail
echo BUILD FAILED
exit /b 1
