#!/bin/bash -eu
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

PREFIX=$WORK/prefix
mkdir -p $PREFIX
export PKG_CONFIG_PATH=$PREFIX/lib/pkgconfig

# The libraries' own test programs are linked during "make", so they need the
# sanitizer runtime too.
export LDFLAGS="$CFLAGS"

echo "fuzzing version: $(git -C $SRC/fuzzing rev-parse HEAD)"
echo "libcups version: $(git -C $SRC/libcups rev-parse HEAD)"
echo "pappl version: $(git -C $SRC/pappl rev-parse HEAD)"

# libcups 3, static
cd $SRC/libcups
git submodule update --init --recursive
./configure --prefix=$PREFIX --enable-static --disable-shared --disable-pam --with-tls=openssl
make -j$(nproc)
make install

# PAPPL, static (the fuzzers don't need USB, PAM, JPEG or PNG)
cd $SRC/pappl
./configure --prefix=$PREFIX --disable-shared --disable-libusb --disable-libpam --disable-libjpeg --disable-libpng
make -j$(nproc) -C pappl libpappl2.a

# fuzzers
FUZZ_DIR=$SRC/fuzzing/projects/pappl/fuzzer
INCLUDES="-I$SRC/pappl $(pkg-config --cflags cups3)"
LIBS="$SRC/pappl/pappl/libpappl2.a $PREFIX/lib/libcups3.a -l:libavahi-client.a -l:libavahi-common.a -l:libdbus-1.a -lssl -lcrypto -lz -lm -lpthread -lsystemd"

for src in $FUZZ_DIR/fuzz_*.c; do
    name=$(basename $src .c)
    $CC $CFLAGS $INCLUDES -c $src -o $WORK/$name.o
    $CXX $CXXFLAGS $LIB_FUZZING_ENGINE $WORK/$name.o -o $OUT/$name $LIBS
done

cp $FUZZ_DIR/*.dict $FUZZ_DIR/*.options $OUT/ 2>/dev/null || true

# seed corpora
cd $SRC/fuzzing/projects/pappl/seeds
for dir in */; do
    dir=${dir%/}
    (cd $dir && zip -q -r $OUT/${dir}_seed_corpus.zip .)
done
