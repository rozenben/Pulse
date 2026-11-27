#!/usr/bin/env bash
# Standalone loop: runs the builder one milestone at a time until the system is complete.
# When the API account runs out of funds it waits, probing every 30 minutes, and resumes by itself.
set -u
PB="$(cd "$(dirname "$0")" && pwd)/pb"
while true; do
  "$PB" run --max-milestones 1 "$@"; code=$?
  case $code in
    0)  echo "pulse-builder: system complete"; exit 0 ;;
    10) continue ;;
    30) echo "pulse-builder: review checkpoint reached. Try the system, then run builder/pb continue and restart this loop."; exit 30 ;;
    75) echo "pulse-builder: paused, API account is out of funds. Probing every 30 minutes."
        until "$PB" probe; do sleep 1800; done
        echo "pulse-builder: funds available again, resuming" ;;
    *)  echo "pulse-builder: stopped with exit code $code (see '$PB status')"; exit $code ;;
  esac
done
