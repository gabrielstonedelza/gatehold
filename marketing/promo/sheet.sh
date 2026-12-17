#!/bin/bash
# sheet.sh <cut> t1 t2 ... : a contact sheet of stills in build/<cut>/sheet.jpg
cd "$(dirname "$0")"; cut=$1; shift; node render.mjs $cut still "$@" || exit 1; a=(); for t in "$@"; do a+=(-i build/$cut/stills/$t.jpg); done
n=$#; f=""; l=""; for ((i=0;i<n;i++)); do f+="[$i]scale=-2:400[a$i];"; done; for ((i=0;i<n;i++)); do f+="[a$i]"; done
ffmpeg -y -v error "${a[@]}" -filter_complex "${f}xstack=inputs=$n:grid=${n}x1" -frames:v 1 build/$cut/sheet.jpg
