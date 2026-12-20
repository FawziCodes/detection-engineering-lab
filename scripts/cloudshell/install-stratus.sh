#!/usr/bin/env bash
# Installs Stratus Red Team into ~/bin inside AWS CloudShell.
# Run once; CloudShell keeps $HOME between sessions.
set -euo pipefail

mkdir -p "$HOME/bin"
url=$(curl -fsSL https://api.github.com/repos/DataDog/stratus-red-team/releases/latest \
  | grep -o '"browser_download_url": *"[^"]*Linux_x86_64\.tar\.gz"' \
  | head -1 | sed 's/.*"\(https[^"]*\)"/\1/')

if [ -z "$url" ]; then
  echo "Could not find the Linux release asset. Check https://github.com/DataDog/stratus-red-team/releases" >&2
  exit 1
fi

echo "Downloading $url"
curl -fsSL "$url" | tar -xz -C "$HOME/bin" stratus
chmod +x "$HOME/bin/stratus"
grep -q 'HOME/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/bin:$PATH"' >> "$HOME/.bashrc"
"$HOME/bin/stratus" version
echo "Done. Open a new CloudShell tab (or run: source ~/.bashrc)."
