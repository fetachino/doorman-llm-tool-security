#!/usr/bin/env bash
# Build demo/doorman-demo.mp4 from captured frames + narration.
#
# Frames are variable-rate captures; the mux uses the real average rate
# computed from demo/timestamps.txt so the narration stays in sync.
set -euo pipefail
cd "$(dirname "$0")"

OUT=doorman-demo.mp4

if [ ! -f narration.wav ]; then
    echo "run: python demo/make_narration.py first" >&2
    exit 1
fi

# 1. real average capture rate from the recorded timestamps
FPS=$(awk '{s+=$2; n++} END {if (n>0) printf "%.4f", n/s; else print "30"}' timestamps.txt)
echo "muxing $(wc -l < timestamps.txt) frames at $FPS fps"

# 2. mux: scale to 1280x720 letterboxed, H.264 + AAC, cut at video length
ffmpeg -y -hide_banner -loglevel error \
    -framerate "$FPS" -i frames/f%05d.jpg \
    -i narration.wav \
    -vf "scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2:color=0x0c0c0e,format=yuv420p" \
    -c:v libx264 -preset medium -crf 20 \
    -c:a aac -b:a 128k \
    -movflags +faststart \
    -shortest "$OUT"

echo "wrote $OUT"
ffprobe -v error -show_entries format=duration,size -of default=noprint_wrappers=1 "$OUT"
