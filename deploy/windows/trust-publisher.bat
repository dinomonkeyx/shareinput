@echo off
:: Trusts dinomonkeyx (Chiranjeeb Das) / shareinput Root CA and publisher cert
:: for the current Windows user so SmartScreen / UAC displays the publisher name.
setlocal
cd /d "%~dp0"
if exist "shareinput-root-ca.cer" (
    certutil -user -addstore Root "shareinput-root-ca.cer"
)
if exist "shareinput-windows.cer" (
    certutil -user -addstore TrustedPublisher "shareinput-windows.cer"
)
echo.
echo Done! Windows now recognizes publisher: dinomonkeyx (Chiranjeeb Das) for shareinput.
echo To remove later: open certmgr.msc and delete "shareinput" entries from Trusted Root / Trusted Publishers.
pause
