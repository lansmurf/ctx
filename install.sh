#!/usr/bin/env sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BIN_DIR="${HOME}/.local/bin"

chmod +x "${REPO_DIR}/ctx.py"
mkdir -p "${BIN_DIR}"
ln -sf "${REPO_DIR}/ctx.py" "${BIN_DIR}/ctx"

echo "Installed ${BIN_DIR}/ctx -> ${REPO_DIR}/ctx.py"
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) echo "Add ${BIN_DIR} to your PATH to run ctx directly." ;;
esac
