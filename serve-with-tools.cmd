@echo off
rem Launch the WRAITH command center with the bundled external tools on PATH.
rem tools-bin holds ffuf/nuclei/dalfox/gobuster; sqlmap/sslyze come from pip (already on PATH).
setlocal
set "PATH=%~dp0tools-bin;%PATH%"
python -m wraith serve --host 127.0.0.1 --port 8787 --out ./wraith-out %*
