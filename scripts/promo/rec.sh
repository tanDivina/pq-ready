#!/bin/bash
# rec.sh start <name> | stop   -- full-screen capture (no cursor) into raw/<name>.mp4
D="$HOME/Desktop/PQReady_Video/raw"; mkdir -p "$D"; P="$D/.pid"
case "$1" in
  start) ffmpeg -hide_banner -loglevel error -y -f avfoundation -capture_cursor 0 -framerate 30 -i "1:none" -c:v libx264 -preset ultrafast -crf 16 -pix_fmt yuv420p "$D/$2.mp4" </dev/null >/dev/null 2>"$D/$2.log" & echo $! > "$P"; echo "rec $2 pid $(cat $P)";;
  stop) kill -INT "$(cat $P)"; sleep 2; ls -la "$D" | tail -n +4 | grep mp4;;
esac
