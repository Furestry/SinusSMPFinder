@echo off
chcp 65001 > nul
echo Компиляция SinusSMPFinder...

REM Установка путей для MinGW64
set "MINGW64_PATH=%~dp0mingw64\bin"
if exist "%MINGW64_PATH%\g++.exe" (
    set "PATH=%MINGW64_PATH%;%PATH%"
) else (
    echo Ошибка: MinGW64 не найден в папке mingw64!
    echo Убедитесь, что MinGW64 установлен в папке mingw64 рядом со скриптом.
    echo.
    pause
    exit /b 1
)

REM Проверяем наличие CMake
where cmake >nul 2>nul
if %errorlevel% neq 0 (
    echo Ошибка: CMake не найден в системе!
    echo Установите CMake и добавьте в PATH.
    echo.
    pause
    exit /b 1
)

REM Проверяем и создаем patterns.inc если его нет
if not exist "sstool\patterns.inc" (
    echo Создание пустого patterns.inc...
    echo // Пусто > "sstool\patterns.inc"
)

REM Создаем папку build и переходим в нее
if not exist "build" mkdir build
cd build || exit /b 1

REM Запускаем CMake с генерацией для MinGW Makefiles
echo Настройка проекта с CMake...
cmake .. -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release || (
    echo.
    echo Ошибка CMake!
    echo Проверьте наличие CMakeLists.txt в корневой папке.
    echo.
    pause
    exit /b 1
)

REM Собираем проект
echo Сборка проекта...
cmake --build . --config Release -- -j%NUMBER_OF_PROCESSORS% || (
    echo.
    echo Ошибка сборки!
    echo.
    pause
    exit /b 1
)

REM Проверяем наличие собранного файла
if exist "Release\SinusSMPFinder.exe" (
    echo.
    echo ========================================
    echo Сборка завершена успешно!
    echo Исполняемый файл: build\Release\SinusSMPFinder.exe
    echo ========================================
) else if exist "SinusSMPFinder.exe" (
    echo.
    echo ========================================
    echo Сборка завершена успешно!
    echo Исполняемый файл: build\SinusSMPFinder.exe
    echo ========================================
) else (
    echo.
    echo Ошибка: Исполняемый файл не найден после сборки!
    echo.
    pause
    exit /b 1
)

echo.
pause