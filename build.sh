#!/bin/bash
# Build CouchCommander-Vita.vpk. Requires VitaSDK (vdpm) + vita2d.
# First-time toolchain setup (official VitaSDK installer):
#   git clone https://github.com/vitasdk/vdpm
#   cd vdpm && ./bootstrap-vitasdk.sh --install-dir "$HOME/workspace/vitasdk"
#   export VITASDK="$HOME/workspace/vitasdk" PATH="$VITASDK/bin:$PATH"
#   vdpm install libvita2d mbedtls
set -e
cd "$(dirname "$0")"
: "${VITASDK:=$HOME/workspace/vitasdk}"
export VITASDK
export PATH="$VITASDK/bin:$PATH"
if [ ! -x "$VITASDK/bin/arm-vita-eabi-gcc" ]; then
  echo "VitaSDK not found at $VITASDK - see header of this script." >&2
  exit 1
fi
if [ ! -f "$VITASDK/arm-vita-eabi/lib/libvita2d.a" ]; then
  echo "Installing vita2d via vdpm..."
  vdpm install libvita2d
fi
if [ ! -f "$VITASDK/arm-vita-eabi/lib/libmbedcrypto.a" ]; then
  echo "Installing mbedtls via vdpm (Fire/Android ADB RSA)..."
  vdpm install mbedtls
fi
# LiveArea requires 8-bit indexed PNGs; RGB assets cause VitaShell 0x8010113D.
python3 tools/quantize_livearea.py
rm -rf build
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j"$(nproc)"
cp CouchCommanderVita.vpk "$HOME/workspace/your_files/CouchCommander-Vita.vpk"
echo "Done: ~/workspace/your_files/CouchCommander-Vita.vpk"
