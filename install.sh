#!/bin/sh
# Install into an existing volatility3 as windows.registry.autoruns
set -e
DEST=$(python3 -c "import volatility3,os;print(os.path.join(os.path.dirname(volatility3.__file__),'plugins','windows','registry'))")
cp "$(dirname "$0")/plugins/autoruns.py" "$DEST/autoruns.py"
echo "installed to $DEST/autoruns.py -> vol -f IMG windows.registry.autoruns"
