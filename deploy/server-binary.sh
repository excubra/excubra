#!/bin/bash
# Puts the server's binary in place and the command `excubra` for people. Runs as root on
# the server, called by provision-server.sh and update-server.sh:
#
#   server-binary.sh ./excubra_linux_amd64
#
# The binary lives where the server may replace it, because it updates itself (ADR-0006).
# So root neither follows what lies in that directory nor starts what comes from there:
# whoever took the server's user over would have the host otherwise.
set -euo pipefail
BINARY="${1:?usage: server-binary.sh <excubra binary>}"
BIN=/opt/excubra/bin
CMD=/usr/local/bin/excubra
as_server() { runuser -u excubra -- "$@"; }

install -d -m 0755 -o excubra -g excubra "$BIN"
echo "   was:  $(as_server "$BIN/excubra" version 2>/dev/null || echo none)"
# written next to the old one, then swapped: never a half-written binary
as_server sh -c 'umask 022 && rm -f "$1.new" && cat > "$1.new" && chmod 0755 "$1.new" && mv -f "$1.new" "$1"' sh "$BIN/excubra" < "$BINARY"
echo "   new:  $(as_server "$BIN/excubra" version)"

# The command belongs to root and starts the binary as the server's user. The units that use
# it run as that user already.
rm -f "$CMD.new"
cat > "$CMD.new" <<WRAPPER
#!/bin/sh
if [ "\$(id -u)" = 0 ]; then
  cd / && exec runuser -u excubra -- $BIN/excubra "\$@"
fi
exec $BIN/excubra "\$@"
WRAPPER
chmod 0755 "$CMD.new"
mv -f "$CMD.new" "$CMD"
