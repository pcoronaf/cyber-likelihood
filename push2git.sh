#!/usr/bin/env bash
git add .gitignore
find . -maxdepth 1 -type f ! -name ".gitignore" -print0 | xargs -0 git add
git commit -m "New commit - $(date)"
git push -u origin main