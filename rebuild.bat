@echo off
set IDF_PATH=D:\esp-idf-v5.5.2
set IDF_TOOLS_PATH=C:\Users\31\.espressif
call "C:\Users\31\.espressif\python_env\idf5.5_py3.12_env\Scripts\activate.bat"
set "PATH=%IDF_PATH%\tools;C:\Users\31\.espressif\tools\cmake\3.24.0\bin;C:\Users\31\.espressif\tools\ninja\1.12.1;C:\Users\31\.espressif\tools\xtensa-esp-elf\esp-14.2.0_20241119\xtensa-esp-elf\bin;%PATH%"
cd /d "D:\penetrasyon\esp32-wifi-penetration-tool"
python "%IDF_PATH%\tools\idf.py" fullclean
python "%IDF_PATH%\tools\idf.py" build
if %ERRORLEVEL% EQU 0 (
    echo BUILD SUCCESS
    python "%IDF_PATH%\tools\idf.py" -p COM6 flash
    if %ERRORLEVEL% EQU 0 (
        echo FLASH SUCCESS
    ) else (
        echo FLASH FAILED
    )
) else (
    echo BUILD FAILED
)
