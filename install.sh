#!/usr/bin/env bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR"

BIN_NAME="vulninsight"
VENV_DIR="$BASE_DIR/.venv"

echo "[*] Cleaning up any old broken wrappers..."
rm -f "$HOME/.local/bin/$BIN_NAME" 2>/dev/null || true
if [ -w /usr/local/bin ]; then
    rm -f "/usr/local/bin/$BIN_NAME" 2>/dev/null || true
elif command -v sudo >/dev/null 2>&1; then
    sudo rm -f "/usr/local/bin/$BIN_NAME" 2>/dev/null || true
fi

echo "[*] Checking Python 3 and venv support..."
if ! command -v python3 >/dev/null 2>&1 || ! python3 -m venv --help >/dev/null 2>&1; then
    echo "[*] Installing python3-venv and python3-pip via apt..."
    if command -v sudo >/dev/null 2>&1; then
        sudo apt-get update -qq
        sudo apt-get install -y -qq python3 python3-venv python3-pip
    else
        apt-get update -qq
        apt-get install -y -qq python3 python3-venv python3-pip
    fi
fi

echo "[*] Creating fresh isolated virtual environment (.venv)..."
rm -rf "$VENV_DIR"
python3 -m venv "$VENV_DIR"

echo "[*] Upgrading pip, setuptools, and wheel..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel -q

echo "[*] Installing all required Python dependencies..."
"$VENV_DIR/bin/python" -m pip install -r requirements.txt -q
"$VENV_DIR/bin/python" -m pip install --no-build-isolation --no-deps -e . -q

echo "[*] Installing Chromium & system libraries for DOM XSS detection..."
if ! "$VENV_DIR/bin/python" -m playwright install --with-deps chromium -q; then
    "$VENV_DIR/bin/python" -m playwright install chromium -q || true
fi

mkdir -p reports

WRAPPER_CONTENT="#!/usr/bin/env bash
exec \"$VENV_DIR/bin/vulninsight\" \"\$@\"
"

echo "[*] Registering global '$BIN_NAME' command..."
if [ -w /usr/local/bin ]; then
    printf "%s" "$WRAPPER_CONTENT" > "/usr/local/bin/$BIN_NAME"
    chmod +x "/usr/local/bin/$BIN_NAME"
    INSTALLED_AT="/usr/local/bin/$BIN_NAME"
elif command -v sudo >/dev/null 2>&1; then
    sudo mkdir -p /usr/local/bin
    printf "%s" "$WRAPPER_CONTENT" | sudo tee "/usr/local/bin/$BIN_NAME" >/dev/null
    sudo chmod +x "/usr/local/bin/$BIN_NAME"
    INSTALLED_AT="/usr/local/bin/$BIN_NAME"
else
    mkdir -p "$HOME/.local/bin"
    printf "%s" "$WRAPPER_CONTENT" > "$HOME/.local/bin/$BIN_NAME"
    chmod +x "$HOME/.local/bin/$BIN_NAME"
    INSTALLED_AT="$HOME/.local/bin/$BIN_NAME"
fi

# Also keep a direct symlink/wrapper in /usr/local/bin if writable so it's always in default PATH
if [ "$INSTALLED_AT" != "/usr/local/bin/$BIN_NAME" ]; then
    if [ -w /usr/local/bin ]; then
        printf "%s" "$WRAPPER_CONTENT" > "/usr/local/bin/$BIN_NAME"
        chmod +x "/usr/local/bin/$BIN_NAME"
        INSTALLED_AT="/usr/local/bin/$BIN_NAME"
    elif command -v sudo >/dev/null 2>&1; then
        sudo mkdir -p /usr/local/bin
        printf "%s" "$WRAPPER_CONTENT" | sudo tee "/usr/local/bin/$BIN_NAME" >/dev/null
        sudo chmod +x "/usr/local/bin/$BIN_NAME"
        INSTALLED_AT="/usr/local/bin/$BIN_NAME"
    fi
fi

TARGET_BIN_DIR="$(dirname "$INSTALLED_AT")"
for rc_file in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$rc_file" ] && ! grep -q "$TARGET_BIN_DIR" "$rc_file"; then
        echo "export PATH=\"$TARGET_BIN_DIR:\$PATH\"" >> "$rc_file"
    fi
done
export PATH="/usr/local/bin:$HOME/.local/bin:$TARGET_BIN_DIR:$PATH"
hash -r 2>/dev/null || true

echo "[*] Verifying global 'vulninsight' execution..."
"$INSTALLED_AT" --help >/dev/null

echo ""
echo "[+] VulnInsight is installed and ready to run immediately: $BIN_NAME -> $INSTALLED_AT"
echo "    vulninsight -u https://example.com -o reports/report.pdf"
