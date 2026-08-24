#!/usr/bin/env bash
set -u
if [ ! -f /usr/include/sqlite3.h ]; then
  echo "libsqlite3-dev is required:  sudo apt install libsqlite3-dev"; exit 1
fi
gcc store_v2.c -o store_v2 -lsqlite3 -O0 -fno-stack-protector -no-pie -w \
  && echo "built store_v2" || { echo "compile failed"; exit 1; }
