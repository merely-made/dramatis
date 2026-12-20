#!/usr/bin/env bash

set -euo pipefail

MERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BIN="${XDG_DATA_HOME:-$HOME/.local/share}/personae/bin"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="$UNIT_DIR/personae-agent.service"
KEYRING_SERVICE="personae-vault"
PASSPHRASE_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/personae/passphrase"

VAULT="${XDG_DATA_HOME:-$HOME/.local/share}/personae/vault"
SOCKET="${XDG_RUNTIME_DIR:-$VAULT}/personae-agent.sock"

command -v systemctl >/dev/null 2>&1 || {
    echo "systemctl not found: this script installs a systemd --user unit." >&2
    echo "on a non-systemd system, run personae-agent from your session's" >&2
    echo "own startup mechanism with the same arguments the unit below uses." >&2
    exit 1
}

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

mkdir -p "$BIN" "$UNIT_DIR" "$VAULT" "$(dirname "$PASSPHRASE_FILE")"

systemctl --user stop personae-agent.service 2>/dev/null || true

install -m 755 "$MERE/target/release/personae-agent" "$BIN/personae-agent"
install -m 755 "$MERE/target/release/personae-vault" "$BIN/personae-vault"
echo "installed to $BIN"

cat > "$BIN/personae-agent-start" <<WRAPPER
#!/usr/bin/env bash
set -euo pipefail
if command -v secret-tool >/dev/null 2>&1 &&
   PERSONAE_PASSPHRASE="\$(secret-tool lookup service $KEYRING_SERVICE account "\$USER" 2>/dev/null)" &&
   [ -n "\$PERSONAE_PASSPHRASE" ]; then
    :
elif [ -r "$PASSPHRASE_FILE" ]; then
    PERSONAE_PASSPHRASE="\$(head -n1 "$PASSPHRASE_FILE")"
else
    echo "no passphrase found." >&2
    echo "store one with:" >&2
    echo "  secret-tool store --label='personae vault' service $KEYRING_SERVICE account \\"\\\$USER\\"" >&2
    echo "or write one line to $PASSPHRASE_FILE (mode 600)." >&2
    exit 1
fi
export PERSONAE_PASSPHRASE
exec "$BIN/personae-agent" --dir "$VAULT" --socket "$SOCKET"
WRAPPER
chmod 755 "$BIN/personae-agent-start"

cat > "$UNIT" <<UNITEOF
[Unit]
Description=personae SSH agent (vault keys and certificates)
Documentation=https://github.com/merely-made/mere
After=graphical-session.target

[Service]
Type=simple
ExecStart=$BIN/personae-agent-start
Restart=on-failure
RestartSec=2
LimitCORE=0
PrivateTmp=true
ProtectHome=read-write
NoNewPrivileges=true

[Install]
WantedBy=default.target
UNITEOF

echo "registering the login unit"
systemctl --user daemon-reload
systemctl --user enable --now personae-agent.service
sleep 2
systemctl --user --no-pager --lines=0 status personae-agent.service || true

echo
echo "agent started. Point your shell at it:"
echo "  export SSH_AUTH_SOCK=\"$SOCKET\""
echo
echo "then 'ssh-add -l' lists vault keys, each once as an ED25519-CERT"
echo "(the personae certificate) and once as the bare key."
echo
echo "add that export to ~/.bashrc to make it stick — it replaces the system"
echo "agent for that shell, so keys held only by the system agent stop"
echo "resolving there."
echo
echo "to keep the agent running after you log out:  loginctl enable-linger \$USER"
echo "logs:  journalctl --user -u personae-agent -f"
