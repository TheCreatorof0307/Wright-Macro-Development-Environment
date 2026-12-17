#!/usr/bin/env bash
# Build Pod K6 offscreen UI harness against existing wright-ui objects.
# Writes only to /tmp/opencode and never modifies repo build outputs or source.
set -euo pipefail

REPO=/home/kira0/wright-sde
BUILD=/mnt/kira1/build/wright-sde/cmake
OUT=/tmp/opencode
CXX=/usr/bin/clang++

cp "$BUILD/CMakeFiles/wright-ui.dir/ui/src/main.cpp.o" "$OUT/k6_main_renamed.o"
objcopy --redefine-sym main=wright_ui_original_main "$OUT/k6_main_renamed.o"

"$CXX" -std=c++20 -O1 -fPIC -fstack-protector-strong -fstack-clash-protection \
  -fcf-protection=full -D_FORTIFY_SOURCE=3 \
  -DQT_CORE_LIB -DQT_GUI_LIB -DQT_NETWORK_LIB -DQT_NO_DEBUG -DQT_PDF_LIB -DQT_SQL_LIB \
  -DQT_SVG_LIB -DQT_WIDGETS_LIB -DWRIGHT_ENABLE_AGENTS=1 -DWRIGHT_HAS_QT_PDF=1 \
  -DWRIGHT_HAS_QT_SVG=1 -DWRIGHT_SOURCE_DIR=\"$REPO\" \
  -I"$BUILD/wright-ui_autogen/include" -I"$REPO/ui/src" -I"$REPO/include" \
  -isystem /usr/include/qt6/QtCore -isystem /usr/include/qt6 -isystem /usr/lib/qt6/mkspecs/linux-g++ \
  -isystem /usr/include/qt6/QtNetwork -isystem /usr/include/qt6/QtWidgets -isystem /usr/include/qt6/QtGui \
  -isystem /usr/include/qt6/QtSql -isystem /usr/include/qt6/QtSvg -isystem /usr/include/qt6/QtPdf \
  -c "$REPO/docs/swarm/catastrophe/scripts/k6_ui_harness.cpp" -o "$OUT/k6_ui_harness.o"

python3 - "$BUILD/build.ninja" > "$OUT/k6_link_args.txt" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
m = re.search(r'^build wright-ui: CXX_EXECUTABLE_LINKER__wright-ui_Release (.+)$', txt, re.M)
assert m, "wright-ui link rule not found"
cmake = "/mnt/kira1/build/wright-sde/cmake/"
out = []
for p in m.group(1).split():
    if p == "CMakeFiles/wright-ui.dir/ui/src/main.cpp.o":
        out.append("/tmp/opencode/k6_main_renamed.o")
    elif p.endswith(".o") and p.startswith("CMakeFiles/"):
        out.append(cmake + p)
    elif p == "libwright_ipc.a":
        out.append(cmake + p)
    elif p.startswith("/usr/lib/"):
        out.append(p)
print(" ".join(out))
PY

# shellcheck disable=SC2046
"$CXX" -fuse-ld=lld -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
  "$OUT/k6_ui_harness.o" $(cat "$OUT/k6_link_args.txt") -o "$OUT/k6_ui_harness"
echo "built $OUT/k6_ui_harness"
