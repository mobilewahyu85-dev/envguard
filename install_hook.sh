#!/usr/bin/env bash
set -e

TARGET="${1:-.}"
HOOK_DIR="$TARGET/.git/hooks"
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/envguard.py"

if [ ! -d "$HOOK_DIR" ]; then
  echo "[ERROR] Folder .git tidak ditemukan di: $TARGET"
  exit 1
fi

cat << HOOK > "$HOOK_DIR/pre-commit"
#!/usr/bin/env bash
python3 "$SCRIPT_PATH" "\$(git rev-parse --show-toplevel)"
if [ \$? -ne 0 ]; then
  echo "[EnvGuard] Commit dibatalkan karena terdeteksi potensi kebocoran secret."
  exit 1
fi
HOOK

chmod +x "$HOOK_DIR/pre-commit"
echo "[OK] Pre-commit hook EnvGuard aktif di: $HOOK_DIR/pre-commit"
