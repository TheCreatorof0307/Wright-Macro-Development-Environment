#!/usr/bin/env bash
# Build Pod K6 async/SHM client probe against existing libwright_ipc.a.
set -euo pipefail
REPO=/home/kira0/wright-sde
BUILD=/mnt/kira1/build/wright-sde/cmake
OUT=/tmp/opencode
CXX=/usr/bin/clang++

"$CXX" -std=c++20 -O1 -fPIC -DWRIGHT_ENABLE_AGENTS=1 \
  -I"$REPO/ui/src" -I"$REPO/include" -I/usr/include/blake3 \
  -isystem /usr/include/qt6/QtCore -isystem /usr/include/qt6 \
  -isystem /usr/lib/qt6/mkspecs/linux-g++ -isystem /usr/include/qt6/QtNetwork \
  -DQT_CORE_LIB -DQT_NETWORK_LIB -DQT_NO_DEBUG \
  -c "$REPO/docs/swarm/catastrophe/scripts/k6_ipc_async.cpp" -o "$OUT/k6_ipc_async.o"
"$CXX" "$OUT/k6_ipc_async.o" "$BUILD/libwright_ipc.a" \
  /usr/lib/libQt6Core.so.6 /usr/lib/libQt6Network.so.6 /usr/lib/libblake3.so \
  -o "$OUT/k6_ipc_async"
echo "built $OUT/k6_ipc_async"
