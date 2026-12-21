#!/usr/bin/env bash
# Roll out the ontology fleet snapshot to this host's Shield backend.
#
# Generates xb:FleetMembership Turtle from the operator's control plane
# (~/.integrity/agents.json by default), installs it where the Shield service
# can read it, points SHIELD_FLEET_SNAPSHOT_FILE at it in backend.env, restarts
# the service and probes the projection. Idempotent: re-running replaces the
# snapshot and the one env line instead of appending duplicates.
#
# Must run as root (it edits /etc and restarts a system unit); generation runs
# as the service user so the snapshot is never root-owned.
#
#   sudo ops/apply_fleet_snapshot.sh --tenant jacob-v-universe-org
#   sudo ops/apply_fleet_snapshot.sh --tenant T --host ws-1 --no-restart
#
set -euo pipefail

SERVICE="xibalba-shield-backend.service"
ENV_FILE="/etc/xibalba-shield/backend.env"
SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:8435}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname -- "$SCRIPT_DIR")"

TENANT="${SHIELD_TENANT_ID:-}"
HOST_NAME="$(hostname)"
CONTROL_PLANE=""
OUT=""
PYTHON=""
DO_RESTART=1

usage() {
    cat <<'EOF'
Roll out the ontology fleet snapshot to this host's Shield backend.

Generates xb:FleetMembership Turtle from the operator's control plane,
installs it where the Shield service can read it, sets
SHIELD_FLEET_SNAPSHOT_FILE in backend.env, restarts the service and probes
the projection. Idempotent. Must run as root.

  sudo ops/apply_fleet_snapshot.sh --tenant jacob-v-universe-org
  sudo ops/apply_fleet_snapshot.sh --tenant T --host ws-1 --no-restart

Options:
  --tenant ID            Shield tenant to project (default: $SHIELD_TENANT_ID)
  --host NAME            Host name for dedicated local agents (default: hostname)
  --control-plane PATH   agents.json to read (default: <user home>/.integrity/agents.json)
  --out PATH             Snapshot destination (default: <user home>/.xibalba-shield/fleet.ttl)
  --python PATH          Interpreter with this repo + rdflib importable
  --no-restart           Write the snapshot and env file, do not restart the service
  -h, --help             Show this help
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --tenant) TENANT="${2:-}"; shift 2 ;;
        --host) HOST_NAME="${2:-}"; shift 2 ;;
        --control-plane) CONTROL_PLANE="${2:-}"; shift 2 ;;
        --out) OUT="${2:-}"; shift 2 ;;
        --python) PYTHON="${2:-}"; shift 2 ;;
        --no-restart) DO_RESTART=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "must run as root (it edits $ENV_FILE and restarts $SERVICE)"

TARGET_USER="${SUDO_USER:-xibalba}"
[ "$TARGET_USER" != "root" ] || die "no service user: run via sudo from the agent owner, or set SUDO_USER"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "cannot resolve home directory for user $TARGET_USER"

CONTROL_PLANE="${CONTROL_PLANE:-$TARGET_HOME/.integrity/agents.json}"
OUT="${OUT:-$TARGET_HOME/.xibalba-shield/fleet.ttl}"
[ -r "$CONTROL_PLANE" ] || die "control plane not readable: $CONTROL_PLANE"
[ -n "$TENANT" ] || die "--tenant (or SHIELD_TENANT_ID) is required"
[ -f "$ENV_FILE" ] || die "env file not found: $ENV_FILE"

if [ -z "$PYTHON" ]; then
    if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
        PYTHON="$REPO_ROOT/.venv/bin/python"
    else
        PYTHON="$(command -v python3 || true)"
    fi
fi
[ -n "$PYTHON" ] || die "no python found; pass --python"
"$PYTHON" -c 'import rdflib' 2>/dev/null || die "$PYTHON cannot import rdflib; pass --python with the Shield environment"

OUT_DIR="$(dirname -- "$OUT")"
install -d -m 0755 -o "$TARGET_USER" -g "$TARGET_USER" "$OUT_DIR"

STAGE="$(mktemp "$OUT_DIR/.fleet.XXXXXX.ttl")"
cleanup() { rm -f -- "$STAGE"; }
trap cleanup EXIT
chown "$TARGET_USER:$TARGET_USER" "$STAGE"

note "Projecting $CONTROL_PLANE -> $OUT (tenant $TENANT, host $HOST_NAME)"
runuser -u "$TARGET_USER" -- env PYTHONPATH="$REPO_ROOT" "$PYTHON" -m shield.build_fleet_snapshot \
    --control-plane "$CONTROL_PLANE" \
    --tenant "$TENANT" \
    --host "$HOST_NAME" \
    --out "$STAGE"

MEMBERS="$("$PYTHON" - "$STAGE" <<'PY'
import sys
from rdflib import Graph, Namespace
from rdflib.namespace import RDF

xb = Namespace("https://ontology.xibalba.solutions/ns#")
graph = Graph().parse(sys.argv[1], format="turtle")
print(len(list(graph.subjects(RDF.type, xb.FleetMembership))))
PY
)"
[ "$MEMBERS" -gt 0 ] || die "generated snapshot has no fleet memberships; refusing to install it"
chmod 0644 "$STAGE"
mv -f -- "$STAGE" "$OUT"
trap - EXIT
note "Installed $MEMBERS memberships at $OUT"

BACKUP="$ENV_FILE.bak.$(date +%Y%m%d%H%M%S)"
cp -a -- "$ENV_FILE" "$BACKUP"
TMP_ENV="$(mktemp)"
grep -v '^SHIELD_FLEET_SNAPSHOT_FILE=' "$ENV_FILE" > "$TMP_ENV" || true
printf 'SHIELD_FLEET_SNAPSHOT_FILE=%s\n' "$OUT" >> "$TMP_ENV"
# Write through the existing file so its owner and mode are untouched.
cat -- "$TMP_ENV" > "$ENV_FILE"
rm -f -- "$TMP_ENV"
note "Set SHIELD_FLEET_SNAPSHOT_FILE in $ENV_FILE (backup: $BACKUP)"

if [ "$DO_RESTART" -eq 1 ]; then
    systemctl restart "$SERVICE"
    note "Restarted $SERVICE"
    TOKEN_FILE="$TARGET_HOME/.xibalba-shield/backend-admin.token"
    if [ -r "$TOKEN_FILE" ]; then
        for _ in 1 2 3 4 5; do
            if curl -fsS --max-time 3 \
                -H "Authorization: Bearer $(cat -- "$TOKEN_FILE")" \
                "$SHIELD_URL/api/shield/agents?tenant_id=$TENANT" > /dev/null; then
                note "Projection reachable at $SHIELD_URL/api/shield/agents"
                exit 0
            fi
            sleep 2
        done
        printf 'warning: service restarted but the projection probe did not answer yet\n' >&2
        exit 0
    fi
    printf 'warning: admin token file not readable (%s); skipped the projection probe\n' "$TOKEN_FILE" >&2
fi
