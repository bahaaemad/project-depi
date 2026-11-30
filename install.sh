#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -d "venv" ]; then
    python3 -m venv venv
fi

source venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements.txt -q

sed -i '1s|^#!.*|#!/usr/bin/env python3|' "$SCRIPT_DIR/scanner.py"
chmod +x "$SCRIPT_DIR/scanner.py"

if [ -L /usr/local/bin/vuln ]; then
    sudo rm -f /usr/local/bin/vuln
fi

sudo ln -sf "$SCRIPT_DIR/scanner.py" /usr/local/bin/vulninsight

echo -e "\033[92m[+] Installed successfully! You can now run 'vulninsight' from any directory:\033[0m"
echo "    vulninsight -u \"https://example.com/\" -o \"reports/lab.pdf\""
