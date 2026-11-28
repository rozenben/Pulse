#!/usr/bin/env bash
# Run Pulse inside the Docker toolbox without `make` (works in Git Bash on Windows,
# macOS and Linux). Only Docker is needed.
#
#   bash scripts/docker-review.sh          # guided review, then open http://localhost:5173
#   bash scripts/docker-review.sh fresh    # the same, with a new simulated phone (new number)
#   bash scripts/docker-review.sh public   # public HTTPS URL + password + QR: use it from your phone
#   bash scripts/docker-review.sh shell    # a shell inside the toolbox (all make targets work)
#   bash scripts/docker-review.sh test     # run the whole test suite
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-review}

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker Desktop (or the Docker service) and try again." >&2
  exit 1
fi

# Inside the Linux container, shell scripts with Windows (CRLF) line endings fail.
if grep -q $'\r' scripts/review.sh 2>/dev/null; then
  cat >&2 <<'EOF'
This checkout has Windows line endings, which break the scripts inside the Linux container.
Fix it once (this discards uncommitted changes in this folder), then run this script again:

  git config core.autocrlf false
  git rm -rq --cached . && git reset -q --hard
EOF
  exit 1
fi

# Git Bash (MSYS) rewrites arguments that look like paths (/work -> C:/Program Files/Git/work);
# turn that off and give Docker a Windows-style source path.
export MSYS_NO_PATHCONV=1
SRC=$(pwd -W 2>/dev/null || pwd)

# Older Git Bash terminals (mintty without ConPTY) need winpty for an interactive `docker run -it`.
PREFIX=()
if [[ -n "${MSYSTEM:-}" && ! -t 0 ]] && command -v winpty >/dev/null; then
  PREFIX=(winpty)
fi

echo "Building the toolbox image (first time: about 10-20 minutes)..."
docker build -f deploy/toolbox.Dockerfile -t pulse-toolbox .

RUN=(docker run --rm -it -w /work -v "$SRC:/work"
  -v pulse-dev:/work/.dev -v pulse-target:/work/target -v pulse-node-modules:/work/web/node_modules
  -v pulse-go:/root/go -v pulse-cargo-registry:/root/.cargo/registry)
WEB=(-p 127.0.0.1:5173:5173 -e PULSE_RUN_WEB_HOST=0.0.0.0)

case "$mode" in
  review) ${PREFIX[@]+"${PREFIX[@]}"} "${RUN[@]}" "${WEB[@]}" pulse-toolbox bash -lc "make setup && scripts/review.sh" ;;
  fresh)  ${PREFIX[@]+"${PREFIX[@]}"} "${RUN[@]}" "${WEB[@]}" -e PULSE_REVIEW_NEW_PHONE=1 pulse-toolbox bash -lc "make setup && scripts/review.sh" ;;
  public) ${PREFIX[@]+"${PREFIX[@]}"} "${RUN[@]}" -e PULSE_REVIEW_PASSWORD -e PULSE_REVIEW_RESET -e NGROK_AUTHTOKEN -e NGROK_DOMAIN \
            pulse-toolbox bash -lc "make setup && scripts/review-public.sh" ;;
  shell)  ${PREFIX[@]+"${PREFIX[@]}"} "${RUN[@]}" "${WEB[@]}" pulse-toolbox bash ;;
  test)   ${PREFIX[@]+"${PREFIX[@]}"} "${RUN[@]}" pulse-toolbox bash -lc "make setup && make test" ;;
  *) echo "usage: bash scripts/docker-review.sh [review|fresh|public|shell|test]" >&2; exit 2 ;;
esac
