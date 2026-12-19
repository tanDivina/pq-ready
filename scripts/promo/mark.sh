#!/bin/bash
python3 -c "import time,sys;print(f'{time.time():.2f} '+' '.join(sys.argv[1:]))" "$@" >> "$HOME/Desktop/PQReady_Video/raw/marks.txt"
