chcp 65001
taskkill /F /IM zzz_packet_capture.exe >nul 2>&1
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release