@echo off
set MSYSTEM=
set MSYSTEM_CARCH=
set MSYSTEM_CHOST=
set MSYSTEM_PREFIX=
set MINGW_CHOST=
set MINGW_PACKAGE_PREFIX=
set MINGW_PREFIX=
set CHERE_INVOKING=
set MSYS=

set IDF_PATH=D:\esp-idf-v5.5.2
set IDF_TOOLS_PATH=C:\Users\31\.espressif
call "C:\Users\31\.espressif\python_env\idf5.5_py3.12_env\Scripts\activate.bat"
set "PATH=C:\Users\31\.espressif\tools\xtensa-esp-elf\esp-14.2.0_20251107\xtensa-esp-elf\bin;C:\Users\31\.espressif\tools\cmake\3.30.2\bin;C:\Users\31\.espressif\tools\ninja\1.12.1;%IDF_PATH%\tools;%PATH%"
cd /d "D:\penetrasyon\esp32-wifi-penetration-tool"
python "%IDF_PATH%\tools\idf.py" -p COM6 flash
if %ERRORLEVEL% EQU 0 (
    echo FLASH SUCCESS
) else (
    echo FLASH FAILED with error %ERRORLEVEL%
)
