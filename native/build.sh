#!/usr/bin/env bash
set -ex

[[ -z "$TARGET" ]] && echo "Please set the TARGET variable" && exit 1
[[ -z "$CMAKE_DEFAULT_OPTS" ]] && echo "Please set the CMAKE_DEFAULT_OPTS variable" && exit 1

cd "$(dirname "$0")"

cd secp256k1

# x86_64 builds are pinned to the baseline ISA: compiler defaults vary between build machines (newer
# distributions may default to x86-64-v3) and would produce binaries that crash on older CPUs (SIGILL).
X86_64_BASELINE="-DCMAKE_C_FLAGS=-march=x86-64"

case $TARGET in
  "mingw")
    CMAKE_OPTS="-DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_TOOLCHAIN_FILE=cmake/x86_64-w64-mingw32.toolchain.cmake $X86_64_BASELINE"
    ;;
  "linux")
    CMAKE_OPTS="-DCMAKE_POSITION_INDEPENDENT_CODE=ON $X86_64_BASELINE"
    ;;
  "linuxArm64")
    CMAKE_OPTS="-DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_TOOLCHAIN_FILE=../toolchain-aarch64.cmake"
    ;;
  "darwin")
    CMAKE_OPTS=-DCMAKE_OSX_ARCHITECTURES="x86_64;arm64"
    ;;
  *)
    echo "Unknown TARGET=$TARGET"
    exit 1
    ;;
esac

rm -rf ../build_$TARGET
cmake -B ../build_$TARGET ${CMAKE_OPTS} ${CMAKE_DEFAULT_OPTS}
cmake --build ../build_$TARGET  --config Release

cd ..

mkdir -p build/$TARGET
cp -v build_$TARGET/lib/libsecp256k1.a build/$TARGET/ ||  cp -v build_$TARGET/lib/Release/libsecp256k1.a build/$TARGET/

echo "Build done for $TARGET"
