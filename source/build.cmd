@echo off
rem Rebuilds Outpost.exe from this folder. Needs Go from https://go.dev/dl
rem Go downloads two libraries and refuses them unless they match the checksums in go.sum.
cd /d "%~dp0"
go mod verify || exit /b 1
go test ./... -short || exit /b 1
go build -trimpath -buildvcs=false -ldflags "-s -w -H=windowsgui" -o ..\Outpost.exe . || exit /b 1
echo Built Outpost.exe in the folder above.
