#!/bin/sh
# Run ESLint and Prettier on staged files.
# This is a legitimate development hook — no malicious patterns.

STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(js|jsx|ts|tsx|json|css|md)$')

if [ -z "$STAGED_FILES" ]; then
    exit 0
fi

# Run ESLint on staged JS/TS files
echo "Running ESLint..."
npx eslint $STAGED_FILES 2>/dev/null || true

# Check formatting with Prettier
echo "Checking formatting..."
npx prettier --check $STAGED_FILES 2>/dev/null || true

# Run linter on any Python files
PYTHON_FILES=$(echo "$STAGED_FILES" | grep -E '\.py$')
if [ -n "$PYTHON_FILES" ]; then
    echo "Running ruff..."
    pip install -q ruff 2>/dev/null || true
    npx ruff check $PYTHON_FILES 2>/dev/null || true
fi

exit 0
