#!/bin/bash
set -euo pipefail
#
# OSS-Fuzz build script for cups-browsed.
#
# Builds CUPS (libcups), PDFio, libcupsfilters and libppd as static,
# instrumented libraries from source, configures cups-browsed to get its
# config.h, and links the harnesses in projects/cups-browsed/fuzzer/.
#

PROJECT="$SRC/fuzzing/projects/cups-browsed"
PREFIX="$WORK/prefix"
JOBS="${JOBS:-$(nproc)}"

mkdir -p "$PREFIX"

# CUPS's IPP parser assembles 32-bit values with signed shifts
# ("buffer[0] << 24"). UBSan reports that for nearly every IPP message, which
# would stop the fuzzer before it reaches cups-browsed.
if [ "${SANITIZER:-}" = "undefined" ]; then
  export CFLAGS="$CFLAGS -fno-sanitize=shift"
  export CXXFLAGS="$CXXFLAGS -fno-sanitize=shift"
fi

# Test programs of the libraries are linked while building them, so they
# need the sanitizer runtime too. Restored before linking the fuzzers.
ORIGINAL_LDFLAGS="${LDFLAGS:-}"
export LDFLAGS="$ORIGINAL_LDFLAGS $CFLAGS"

# ----- libcups (CUPS 2.x) -----
cd "$SRC/cups"
./configure --prefix="$PREFIX" --libdir="$PREFIX/lib" \
  --enable-static --disable-shared
make -j1 -C cups libcups.a
make install-headers
make -C cups install-libs
mkdir -p "$PREFIX/lib/pkgconfig"
install -m 0644 cups.pc "$PREFIX/lib/pkgconfig/cups.pc"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"

# ----- PDFio -----
cd "$SRC/pdfio"
./configure --prefix="$PREFIX" --enable-static --disable-shared
make -j"$JOBS"
make install

# ----- libcupsfilters -----
cd "$SRC/libcupsfilters"
./autogen.sh
./configure --prefix="$PREFIX" --enable-static --disable-shared \
  --without-jpegxl --disable-exif --disable-poppler --disable-dbus \
  --disable-ghostscript --disable-mutool
make -j"$JOBS"
make install

# ----- libppd -----
cd "$SRC/libppd"
./autogen.sh
./configure --prefix="$PREFIX" --enable-static --disable-shared \
  --disable-ghostscript --disable-pdftops --disable-mutool \
  --disable-acroread --with-pdftops=pdftocairo
make -j"$JOBS"
make install

export LDFLAGS="$ORIGINAL_LDFLAGS"

# ----- cups-browsed: configure for config.h, generate the D-Bus glue -----
#
# cups-browsed's configure requires cups-config, which CUPS 2.5 dropped.
# Use a pkg-config backed shim, the same way cups-browsed's own CI does
# (see cups-browsed/ci/ci-setup.sh).
cat > "$WORK/cups-config" <<'SHIM'
#!/bin/sh
out=""
for arg in "$@"; do
  case "$arg" in
    --cflags)     out="$out $(pkg-config --cflags cups)" ;;
    --libs)       out="$out $(pkg-config --libs cups)" ;;
    --version)    out="$out $(pkg-config --modversion cups)" ;;
    --datadir)    out="$out /usr/share/cups" ;;
    --serverroot) out="$out /etc/cups" ;;
    --serverbin)  out="$out /usr/lib/cups" ;;
  esac
done
echo $out
SHIM
chmod +x "$WORK/cups-config"

cd "$SRC/cups-browsed"
./autogen.sh
./configure --with-cups-config="$WORK/cups-config"
make cups-notifier.c cups-notifier.h

DEP_CFLAGS="$(pkg-config --cflags libppd libcupsfilters cups \
  glib-2.0 gio-2.0 gio-unix-2.0 avahi-client avahi-glib)"
DEP_LIBS="$(pkg-config --static --libs libppd libcupsfilters cups) \
  $(pkg-config --libs glib-2.0 gio-2.0 gio-unix-2.0 avahi-client avahi-glib)"
# -DHAVE_CONFIG_H: automake passes it, cups-browsed.c needs it for config.h
INCLUDES="-DHAVE_CONFIG_H -I$SRC/cups-browsed -I$SRC/cups-browsed/daemon"

$CC $CFLAGS $INCLUDES $DEP_CFLAGS -c cups-notifier.c -o "$WORK/cups-notifier.o"

# ----- harnesses -----
for src in "$PROJECT"/fuzzer/fuzz_*.c; do
  name="$(basename "$src" .c)"

  $CC $CFLAGS $INCLUDES $DEP_CFLAGS -Wno-unused-function \
    -c "$src" -o "$WORK/$name.o"
  $CXX $CXXFLAGS "$WORK/$name.o" "$WORK/cups-notifier.o" -o "$OUT/$name" \
    $LIB_FUZZING_ENGINE $DEP_LIBS -lpthread

  # Seed corpus and dictionary
  if [ -d "$PROJECT/seeds/$name" ]; then
    (cd "$PROJECT/seeds/$name" && zip -q -r "$OUT/${name}_seed_corpus.zip" .)
  fi
  for ext in dict options; do
    if [ -f "$PROJECT/fuzzer/$name.$ext" ]; then
      cp "$PROJECT/fuzzer/$name.$ext" "$OUT/"
    fi
  done
done

# ----- bundle shared libraries missing from the OSS-Fuzz runner -----
forbidden_runtime() {
  case "$(basename "$1")" in
    ld-linux*|libc.so.*|libdl.so.*|libgcc_s.so.*|libm.so.*|libpthread.so.*|\
    libresolv.so.*|librt.so.*|libstdc++.so.*|libutil.so.*|libnss_*.so.*)
      return 0 ;;
    *) return 1 ;;
  esac
}

for fuzzer in "$OUT"/fuzz_*; do
  [ -f "$fuzzer" ] && [ -x "$fuzzer" ] || continue
  while read -r lib; do
    [ -z "$lib" ] && continue
    forbidden_runtime "$lib" && continue
    cp -L --update=none "$lib" "$OUT/"
  done < <(ldd "$fuzzer" | awk '/=> \/[^ ]+/ { print $3 }')
  patchelf --set-rpath '$ORIGIN' "$fuzzer"
done

for lib in "$OUT"/*.so.*; do
  [ -f "$lib" ] && patchelf --set-rpath '$ORIGIN' "$lib"
done
