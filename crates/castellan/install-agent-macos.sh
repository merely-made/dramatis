#!/usr/bin/env bash

set -euo pipefail

MERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BIN="$HOME/Library/Application Support/personae/bin"
LOGDIR="$HOME/Library/Logs/personae"
PLIST="$HOME/Library/LaunchAgents/org.merely.personae-agent.plist"
LABEL="org.merely.personae-agent"
KEYCHAIN_SERVICE="personae-vault"

VAULT="${XDG_DATA_HOME:-$HOME/.local/share}/personae/vault"
SOCKET="$VAULT/agent.sock"

if ! command -v cargo >/dev/null 2>&1; then
    [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
fi
command -v cargo >/dev/null 2>&1 || {
    echo "cargo not found, and no $HOME/.cargo/env to source." >&2
    echo "install rust first: https://rustup.rs" >&2
    exit 1
}

echo "building the personae bins (castellan, release, agent feature) from $MERE"
( cd "$MERE" && cargo build -p castellan --features agent --release )

mkdir -p "$BIN" "$LOGDIR" "$VAULT" "$(dirname "$PLIST")"

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
sleep 1

install -m 755 "$MERE/target/release/personae-agent" "$BIN/personae-agent"
install -m 755 "$MERE/target/release/personae-vault" "$BIN/personae-vault"
echo "installed to $BIN"

cat > "$BIN/personae-agent-start" <<WRAPPER
#!/bin/bash
set -euo pipefail
PERSONAE_PASSPHRASE="\$(security find-generic-password -a "\$USER" -s $KEYCHAIN_SERVICE -w)" || {
    echo "no passphrase in the Keychain under service '$KEYCHAIN_SERVICE'." >&2
    echo "add it with: security add-generic-password -a \\"\\\$USER\\" -s $KEYCHAIN_SERVICE -w" >&2
    exit 1
}
export PERSONAE_PASSPHRASE
exec "$BIN/personae-agent" --dir "$VAULT" --socket "$SOCKET" --log-file "$LOGDIR/agent.log"
WRAPPER
chmod 755 "$BIN/personae-agent-start"

cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>$BIN/personae-agent-start</string></array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key>
    <dict><key>SuccessfulExit</key><false/></dict>
    <key>StandardErrorPath</key><string>$LOGDIR/agent.stderr.log</string>
    <key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLISTEOF

echo "registering login agent"
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 2

echo
echo "agent started. Point your shell at it:"
echo "  export SSH_AUTH_SOCK=\"$SOCKET\""
echo
echo "then 'ssh-add -l' should list vault keys."
echo "Add that export to ~/.zshrc to make it stick — but note it replaces the"
echo "system agent for that shell, so keys held only by the system agent stop"
echo "resolving there."
echo
echo "log: $LOGDIR/agent.log"
