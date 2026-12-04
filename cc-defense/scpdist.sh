#!/usr/bin/env bash
set -euo pipefail

scp -F /dev/null -i "$HOME/.ssh/w7panel-chrome-149" -o IdentitiesOnly=yes \
  "$(dirname "$0")/ui/dist/frontend.zip" 'afan@172.16.1.149:/home/afan/下载/w7panel-pluginccdefense-frontend.zip'
