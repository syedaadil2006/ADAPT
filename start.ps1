# Start ADAPT locally with every real data source wired up. Usage:  .\start.ps1  [-Port 8010]
param([int]$Port = 8010)
$root = $PSScriptRoot
$env:SRDP_PORT = "$Port"
$env:SRDP_UNSW_PATH = "$root\data\UNSW-NB15"
$env:SRDP_TONIOT_PATH = "$root\data\TON_IoT"
$env:SRDP_CICIDS2018_PATH = "$root\data\CSE-CIC-IDS2018"
$env:SRDP_CICIDS_PATH = "$root\data\CIC-IDS2017"
$env:SRDP_SYSLOG_PORT = "5514"
$env:SRDP_TAIL_PATHS = "$root\sensor-logs\eve.json"
# $env:SRDP_ABUSECH_KEY = "<your abuse.ch Auth-Key>"   # enables live-threatfox / live-urlhaus-api
Set-Location $root
& "$root\.venv\Scripts\python.exe" server.py
