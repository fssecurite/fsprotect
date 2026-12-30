#!/usr/bin/env bash
# Regenerates llms-full.txt: every fsprotect document in one plain file, for
# AI assistants and search crawlers (see https://llmstxt.org). Run after
# editing any of the documents below.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

docs=(README.md USER_MANUAL.md FAQ.md SECURITY.md docs/ARCHITECTURE.md CHANGELOG.md)
{
    echo "# fsprotect: complete documentation"
    echo
    sed -n '/^> /p' llms.txt
    for f in "${docs[@]}"; do
        printf '\n\n---\n\n<!-- source: %s -->\n\n' "$f"
        cat "$f"
    done
} > llms-full.txt
echo "wrote llms-full.txt ($(wc -l < llms-full.txt) lines)"
