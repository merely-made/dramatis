#!/bin/sh
set -eu

[ "$(id -u)" != 0 ] || { echo 'Run as the vault owner, not as root.' >&2; exit 2; }
[ $# -eq 5 ] || { echo 'usage: install-macos.sh SIGNED-APP TEAM-ID DJINN-TEAM-ID SERVER-CERT-SHA1 DJINN-CERT-SHA1' >&2; exit 2; }
app=$1 team=$2 djinn_team=$3 server_cert=$4 djinn_cert=$5
for certificate in "$server_cert" "$djinn_cert"; do
    printf '%s\n' "$certificate" | grep -Eq '^[A-Fa-f0-9]{40}$' || { echo 'Expected an exact signing certificate fingerprint.' >&2; exit 2; }
done
case "$team$djinn_team" in *[!A-Za-z0-9_.-]*|'') echo 'Refusing unexpected characters.' >&2; exit 2;; esac
uid=$(id -u)
here=$(cd "$(dirname "$0")" && pwd)
root="$HOME/Library/Application Support/Merely/djinn-custodian"
state="$root/state"
group="$team.com.merely.djinn.custodian"
executable="$app/Contents/MacOS/djinn-custodian"

[ -d "$app" ] && [ -x "$executable" ] || { echo "$app is not a signed bundle with a djinn-custodian executable." >&2; exit 2; }
[ -f "$app/Contents/embedded.provisionprofile" ] || { echo 'The bundle carries no embedded provisioning profile.' >&2; exit 2; }

hardened() {
    codesign -d --verbose=4 "$1" 2>&1 | grep -q 'flags=.*runtime' || { echo "$1 lacks the hardened runtime." >&2; exit 2; }
    if codesign -d --entitlements - "$1" 2>/dev/null | grep -q get-task-allow; then
        echo "$1 carries get-task-allow." >&2; exit 2
    fi
}
requirement="anchor apple generic and identifier \"com.merely.djinn.custodian\" and certificate leaf[subject.OU] = \"$team\" and certificate leaf = H\"$server_cert\""
codesign --verify --strict --deep --verbose=2 -R="$requirement" "$app"
hardened "$app"
codesign -d --entitlements - "$app" 2>/dev/null | grep -q "$group" || { echo "The bundle's entitlements do not name the Keychain group $group." >&2; exit 2; }

user_root="$HOME/Library/Application Support/Merely"
[ ! -L "$user_root" ] || { echo 'The Merely data directory must not be a link.' >&2; exit 2; }
install -d -m 0700 "$user_root" "$root" "$state" "$state/vault" "$state/data"
rm -rf "$root/djinn-custodian.app"
ditto "$app" "$root/djinn-custodian.app"
chmod -R go-w "$root/djinn-custodian.app"

if [ -e "$root/custodian.json" ]; then
    echo "Kept $root/custodian.json"
else
    cat > "$root/custodian.json" <<EOT
{
  "vault": {"directory": "$state/vault", "data_root": "$state/data"},
  "owner": {"unix_uid": $uid},
  "envelope": {"access_group": "$group"},
  "principals": [
    {"name": "djinn", "match": {"signed": {"team": "$djinn_team", "identifier": "com.merely.djinn", "certificate_sha1": "$djinn_cert"}}}
  ]
}
EOT
    chmod 0600 "$root/custodian.json"
fi
if [ -e "$root/client.json" ]; then
    echo "Kept $root/client.json"
else
    cat > "$root/client.json" <<EOT
{"endpoint": "$root/custody.sock",
 "server": {"signed": [{"team": "$team", "identifier": "com.merely.djinn.custodian", "certificate_sha1": "$server_cert"}]}}
EOT
    chmod 0600 "$root/client.json"
fi

agents="$HOME/Library/LaunchAgents"
install -d -m 0755 "$agents"
name=com.merely.djinn.custodian
sed -e "s|@HOME@|$HOME|g" "$here/packaging/macos/$name.plist.in" > "$agents/$name.plist"
chmod 0644 "$agents/$name.plist"
plutil -lint "$agents/$name.plist"

bin="$root/djinn-custodian.app/Contents/MacOS/djinn-custodian"
echo "Installed under $root. In this login session, run one of:"
echo "  '$bin' init                                                   # a new vault"
echo "  '$bin' adopt --from VAULT-DIR --data-from DJINN-DATA-ROOT"
echo "Djinn starts the custodian when none answers. To start it at login instead:"
echo "  launchctl bootstrap gui/$uid '$agents/$name.plist'"
