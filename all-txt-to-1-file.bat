@echo off
chcp 65001 > nul
title %~f0
cls
echo %~f0

copy /b *.txt 0

echo done
pause
