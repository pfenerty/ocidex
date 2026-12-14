#!/usr/bin/env bash
# Local authenticated dev rig — a real API on :8080 backed by a real Postgres,
# so auth-gated pages (/clusters, /dashboard, /admin) can be looked at in a
# browser instead of only asserted against in happy-dom.
#
# Why this exists: `make frontend-dev-live` proxies to production and is
# therefore signed-out and read-only, which leaves a third of the app
# unverifiable. This rig is the opposite trade: entirely local, so writes are
# safe, and it serves THIS branch's API rather than the deployed one.
#
# No containers. postgresql and nats-server are native binaries in the Flox
# environment; everything below runs out of .dev/ (gitignored).
#
# No GitHub OAuth app exists and none is needed: the API no longer requires one
# (ocidex-fx5k), so the rig configures the mock OIDC issuer and nothing else.
# That makes it the standing proof that an OIDC-only deployment starts -- which
# is why the GitHub vars are blanked explicitly below rather than just omitted:
# `make` exports everything in .env, so a developer with real credentials there
# would otherwise get a two-provider rig and the proof would be silently gone.
#
# The /auth routes ARE exercised here, via cmd/mock-idp (ocidex-iqkt.4): a
# dev-only OIDC issuer on :9999 that the API is pointed at with
# OIDC_ISSUER_URL. Open http://localhost:8080/auth/login/oidc:mock and the mock
# issuer offers a persona to sign in as, which drives the real login →
# callback → session-cookie path. That covers the protocol; the API-key path
# below stays the fast way to switch personas in the browser.
#
# Auth uses no bypass and no new code path. internal/api/middleware.go already
# accepts `Authorization: Bearer <api-key>` as equivalent to a session cookie,
# so the rig mints keys for five seeded personas (see PERSONAS below) and the
# dev vite config injects one. GitHub OAuth is never involved.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEV="$ROOT/.dev"
PGDATA="$DEV/pgdata"
PGPORT=5433
NATS_PORT=4222
API_PORT=8080
IDP_PORT=9999
# Published as the iss claim and used verbatim as OIDC_ISSUER_URL: go-oidc
# rejects a token whose iss differs from the discovery URL by a trailing slash.
IDP_URL="http://127.0.0.1:9999"
ENVFILE="$DEV/dev-auth.env"

export PGHOST=127.0.0.1
export PGPORT
export PGUSER=ocidex
export PGDATABASE=ocidex

log() { printf '\033[36m▸\033[0m %s\n' "$*"; }
die() { printf '\033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

# ── Postgres ────────────────────────────────────────────────────────────────
pg_running() { pg_ctl -D "$PGDATA" status >/dev/null 2>&1; }

start_pg() {
    if [ ! -d "$PGDATA" ]; then
        log "initdb $PGDATA"
        # trust auth: the socket is bound to loopback on a non-default port and
        # holds nothing but throwaway fixture data.
        initdb -D "$PGDATA" -U ocidex --auth=trust >"$DEV/initdb.log" 2>&1 \
            || { cat "$DEV/initdb.log"; die "initdb failed"; }
    fi
    if pg_running; then
        log "postgres already running on :$PGPORT"
    else
        log "starting postgres on :$PGPORT"
        pg_ctl -D "$PGDATA" -l "$DEV/postgres.log" \
            -o "-p $PGPORT -k $DEV -h 127.0.0.1" -w start \
            || { tail -20 "$DEV/postgres.log"; die "postgres failed to start"; }
    fi
    createdb ocidex 2>/dev/null && log "created database ocidex" || true
}

# ── NATS ────────────────────────────────────────────────────────────────────
start_nats() {
    if [ -f "$DEV/nats.pid" ] && kill -0 "$(cat "$DEV/nats.pid")" 2>/dev/null; then
        log "nats already running on :$NATS_PORT"
        return
    fi
    log "starting nats-server on :$NATS_PORT"
    nats-server -p "$NATS_PORT" -js -sd "$DEV/nats" >"$DEV/nats.log" 2>&1 &
    echo $! > "$DEV/nats.pid"
    sleep 1
    kill -0 "$(cat "$DEV/nats.pid")" 2>/dev/null || { tail -20 "$DEV/nats.log"; die "nats failed to start"; }
}

# ── Schema + fixtures ───────────────────────────────────────────────────────
DB_URL="postgres://ocidex@127.0.0.1:$PGPORT/ocidex?sslmode=disable"

migrate() {
    log "applying migrations"
    (cd "$ROOT" && DATABASE_URL="$DB_URL" go run ./cmd/ocidex migrate up) \
        || die "migrations failed"
}

# ── Personas ────────────────────────────────────────────────────────────────
# Six principals, one on each side of every authorization boundary the app
# draws today: a global admin, a namespace owner, a global viewer, a member who
# owns a *different* namespace, and the two non-owner namespace roles. The
# outsider is the one that makes cross-tenant denial observable — without a
# second tenant, "denied" and "nothing there" render identically.
#
# devsecurity and devdeveloper are members of `local`, the namespace the
# fixtures fill, in the two roles that differ in what they came for rather than
# in what they may read. Both may read everything in it; the Workspace and the
# sidebar lead with different things for each (ocidex-y0hg.9), which is only
# observable with two personas whose *roles* differ and whose *data* does not.
#
# Fields: username:github_subject:global_role:owned_namespace:memberships
# where memberships is a comma-separated list of `namespace=role` in addition
# to the owner row implied by owned_namespace.
PERSONAS=(
    "devadmin:1:admin::"
    "devowner:2:member:local:"
    "devsecurity:3:member::local=security"
    "devviewer:4:viewer::"
    "devoutsider:5:member:outsider-lab:"
    "devdeveloper:6:member::local=developer"
)

# Every capability the server knows (internal/authz/capability.go), as a
# Postgres array literal. "Everything" is spelled out rather than left empty
# because api_key.capabilities defaults to '{}', which means a key that can do
# nothing at all.
ALL_CAPABILITIES="{read_private,ingest,trigger_scan,push_inventory,delete_artifact,manage_source,manage_cluster,read_secret,manage_member,delete_namespace,installation_admin}"

# Mints the five personas, each with a fully-capable and a read-only API key. Keys
# are hashed exactly as internal/service/auth.go does it — hex(SHA-256(plaintext)),
# prefix = first 8 chars — so they validate through the ordinary ValidateAPIKey
# path. No bypass, no fixture-only code.
mint_key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' | sed 's/^/ocidex_/'; }

seed_auth() {
    if [ -f "$ENVFILE" ] && psql -tAc "SELECT 1 FROM api_key LIMIT 1" | grep -q 1; then
        log "reusing existing dev credentials ($ENVFILE)"
        return
    fi

    local sql env_body persona user gid role ns extra key hash prefix var
    local pair mns mrole
    sql=""
    env_body=""

    for persona in "${PERSONAS[@]}"; do
        IFS=: read -r user gid role ns extra <<<"$persona"
        # ocidex_user carries no issuer column since ocidex-iqkt.5, so the
        # persona's identity under the github provider is the natural key: the
        # account is found through user_identity, updated if it is there and
        # inserted if it is not, and the identity rows follow. $gid is the
        # GitHub subject; the mock issuer keys on the persona name instead,
        # which is what its login_hint carries.
        sql+="
WITH existing AS (
    SELECT user_id AS id FROM user_identity WHERE provider = 'github' AND subject = '$gid'
), updated AS (
    UPDATE ocidex_user SET display_name = '$user', role = '$role', updated_at = now()
    WHERE id IN (SELECT id FROM existing) RETURNING id
), created AS (
    INSERT INTO ocidex_user (display_name, role)
    SELECT '$user', '$role' WHERE NOT EXISTS (SELECT 1 FROM existing)
    RETURNING id
), persona AS (
    SELECT id FROM updated UNION ALL SELECT id FROM created
)
INSERT INTO user_identity (user_id, provider, subject, email)
SELECT id, 'github', '$gid', NULL FROM persona
UNION ALL
SELECT id, 'oidc:mock', '$user', '$user@ocidex.test' FROM persona
ON CONFLICT (provider, subject) DO NOTHING;
"
        # Two keys per persona, spanning the ceiling (ADR-046): one holding
        # every capability, which resolves to whatever the persona's roles
        # allow, and one holding read_private alone. The _RW/_RO variable names
        # survive the retirement of the read / read-write scopes because that
        # is still what the pair is for.
        for variant in full read; do
            key="$(mint_key)"
            hash="$(printf '%s' "$key" | shasum -a 256 | cut -d' ' -f1)"
            prefix="${key:0:8}"
            if [ "$variant" = full ]; then
                caps="$ALL_CAPABILITIES"
            else
                caps="{read_private}"
            fi
            sql+="
INSERT INTO api_key (user_id, name, key_hash, prefix, capabilities)
SELECT user_id, '$user $variant', '$hash', '$prefix', '$caps'
FROM user_identity WHERE provider = 'github' AND subject = '$gid';
"
            var="OCIDEX_DEV_KEY_$(printf '%s' "$user" | tr '[:lower:]' '[:upper:]')"
            [ "$variant" = full ] && var="${var}_RW" || var="${var}_RO"
            env_body+="$var=$key
"
            # The vite dev config and scripts/dev-fixtures.py both predate the
            # persona roster; devadmin's full key keeps the old name so neither
            # has to know about personas to keep working.
            [ "$user" = "devadmin" ] && [ "$variant" = full ] && \
                env_body+="OCIDEX_DEV_API_KEY=$key
"
        done
        if [ -n "$ns" ]; then
            sql+="
INSERT INTO namespace (name, visibility) VALUES ('$ns', 'private')
ON CONFLICT (name) DO NOTHING;
INSERT INTO namespace_member (namespace_id, user_id, role)
SELECT n.id, i.user_id, 'owner' FROM namespace n, user_identity i
WHERE n.name = '$ns' AND i.provider = 'github' AND i.subject = '$gid'
ON CONFLICT (namespace_id, user_id) DO NOTHING;
"
        fi
        # Non-owner memberships. The SELECT quietly inserts nothing if the
        # namespace does not exist yet, so a persona here has to come after the
        # persona that owns the namespace it joins — which is why the roster is
        # ordered, and why re-running the seed is harmless: DO UPDATE makes a
        # changed role in PERSONAS take effect rather than being ignored.
        if [ -n "$extra" ]; then
            for pair in ${extra//,/ }; do
                mns="${pair%%=*}"
                mrole="${pair#*=}"
                sql+="
INSERT INTO namespace_member (namespace_id, user_id, role)
SELECT n.id, i.user_id, '$mrole' FROM namespace n, user_identity i
WHERE n.name = '$mns' AND i.provider = 'github' AND i.subject = '$gid'
ON CONFLICT (namespace_id, user_id) DO UPDATE SET role = EXCLUDED.role;
"
            done
        fi
    done

    log "seeding ${#PERSONAS[@]} personas, $(( ${#PERSONAS[@]} * 2 )) API keys"
    psql -v ON_ERROR_STOP=1 -q <<SQL
$sql
SQL
    cat > "$ENVFILE" <<ENV
# Generated by scripts/dev-auth.sh — local only, never a real credential.
# One fully-capable (_RW) and one read-only (_RO) key per persona; see PERSONAS.
$env_body
DATABASE_URL=$DB_URL
ENV
    log "credentials written to $ENVFILE"
}

# Prints who exists and what they are a member of. The roster is the whole point
# of the rig — a reviewer has to know which key is which before switching
# personas.
#
# It lists every membership with its role, not just ownership: with two personas
# whose only distinguishing feature is a non-owner role (ocidex-y0hg.9), an
# owner-only roster showed both of them owning nothing and looked identical.
roster() {
    psql -tA -F' ' <<'SQL' 2>/dev/null || echo "  (database not reachable)"
SELECT '  ' || rpad(coalesce(u.display_name, '?'), 13) || rpad(u.role, 7)
       || rpad((SELECT count(*) FROM api_key k WHERE k.user_id = u.id) || ' keys', 8)
       || 'member of: '
       || coalesce(string_agg(n.name || ' (' || m.role || ')', ', ' ORDER BY m.role), '-')
FROM ocidex_user u
LEFT JOIN namespace_member m ON m.user_id = u.id
LEFT JOIN namespace n ON n.id = m.namespace_id
GROUP BY u.id, u.display_name, u.role
ORDER BY u.created_at;
SQL
}

# ── Mock OIDC issuer ────────────────────────────────────────────────────────
# Dev only. Signs with a key generated at startup and issues a token for
# whoever the request names, so it must never be reachable from anything but
# this machine — which is why it binds 127.0.0.1 and ships in no image.
start_idp() {
    if [ -f "$DEV/idp.pid" ] && kill -0 "$(cat "$DEV/idp.pid")" 2>/dev/null; then
        log "mock idp already running on :$IDP_PORT"
        return
    fi
    log "starting mock idp on :$IDP_PORT"
    (
        cd "$ROOT"
        nohup go run ./cmd/mock-idp \
            -addr "127.0.0.1:$IDP_PORT" \
            -issuer "$IDP_URL" \
            -personas "$(printf '%s,' "${PERSONAS[@]%%:*}" | sed 's/,$//')" \
            >"$DEV/idp.log" 2>&1 &
        echo $! > "$DEV/idp.pid"
    )
    for _ in $(seq 1 60); do
        if curl -sf "$IDP_URL/.well-known/openid-configuration" >/dev/null 2>&1; then
            log "mock idp ready"
            return
        fi
        sleep 1
    done
    tail -30 "$DEV/idp.log"
    die "mock idp did not become ready"
}

# ── API ─────────────────────────────────────────────────────────────────────
start_api() {
    if [ -f "$DEV/api.pid" ] && kill -0 "$(cat "$DEV/api.pid")" 2>/dev/null; then
        log "api already running on :$API_PORT"
        return
    fi
    log "starting api on :$API_PORT"
    (
        cd "$ROOT"
        DATABASE_URL="$DB_URL" \
        NATS_URL="nats://127.0.0.1:$NATS_PORT" \
        PORT="$API_PORT" \
        ENVIRONMENT=development \
        DEV_AUTH_ENABLED=true \
        DEV_SKIP_DIGEST_VALIDATION=true \
        LOG_LEVEL=info \
        SESSION_SECRET="$(openssl rand -hex 32)" \
        GITHUB_CLIENT_ID= GITHUB_CLIENT_SECRET= \
        OIDC_ISSUER_URL="$IDP_URL" \
        OIDC_CLIENT_ID=ocidex-dev \
        OIDC_NAME=mock \
        FRONTEND_URL="http://localhost:3200" \
        CORS_ALLOWED_ORIGINS="http://localhost:3200" \
        nohup go run ./cmd/ocidex >"$DEV/api.log" 2>&1 &
        echo $! > "$DEV/api.pid"
    )
    for _ in $(seq 1 60); do
        if curl -sf "http://127.0.0.1:$API_PORT/ready" >/dev/null 2>&1; then
            log "api ready"
            return
        fi
        sleep 1
    done
    tail -30 "$DEV/api.log"
    die "api did not become ready"
}

# The fixtures are a separate script and a separate step on purpose: `up` has to
# stay runnable against an already-seeded rig, and a corpus is the part most
# likely to need re-running on its own while iterating on a page.
seed_fixtures() {
    (cd "$ROOT" && python3 scripts/dev-fixtures.py)
}

stop_all() {
    for svc in api idp nats; do
        if [ -f "$DEV/$svc.pid" ]; then
            # go run spawns the real binary as a child; kill the group.
            pkill -P "$(cat "$DEV/$svc.pid")" 2>/dev/null || true
            kill "$(cat "$DEV/$svc.pid")" 2>/dev/null || true
            rm -f "$DEV/$svc.pid"
            log "stopped $svc"
        fi
    done
    pkill -f 'ocidex/exe/ocidex' 2>/dev/null || true
    if pg_running; then
        pg_ctl -D "$PGDATA" -m fast stop >/dev/null && log "stopped postgres"
    fi
}

case "${1:-up}" in
    up)
        mkdir -p "$DEV"
        start_pg
        start_nats
        migrate
        seed_auth
        # Before the API: it performs OIDC discovery at startup and refuses to
        # start if the issuer is unreachable.
        start_idp
        start_api
        seed_fixtures
        printf '\n\033[32m✓\033[0m rig up — api :%s, postgres :%s, nats :%s, mock idp :%s\n' \
            "$API_PORT" "$PGPORT" "$NATS_PORT" "$IDP_PORT"
        printf '  next: \033[1mmake frontend-dev-auth\033[0m  (:3200, signed out — pick a persona in the switcher)\n'
        printf '  or exercise the real OIDC flow: \033[1mhttp://localhost:%s/auth/login/oidc:mock\033[0m\n' "$API_PORT"
        printf '\n  personas (\033[1mmake dev-auth-status\033[0m to re-print):\n'
        roster
        ;;
    fixtures) seed_fixtures ;;
    down)   stop_all ;;
    status)
        pg_running && echo "postgres: up" || echo "postgres: down"
        [ -f "$DEV/nats.pid" ] && kill -0 "$(cat "$DEV/nats.pid")" 2>/dev/null \
            && echo "nats: up" || echo "nats: down"
        curl -sf "http://127.0.0.1:$API_PORT/ready" >/dev/null 2>&1 \
            && echo "api: up" || echo "api: down"
        curl -sf "$IDP_URL/.well-known/openid-configuration" >/dev/null 2>&1 \
            && echo "mock idp: up" || echo "mock idp: down"
        if pg_running; then
            echo "personas:"
            roster
        fi
        ;;
    # `key` alone is devadmin's fully-capable key (what the vite config injects);
    # `key devviewer ro` picks any persona/scope out of the roster.
    key)
        if [ -z "${2:-}" ]; then
            grep '^OCIDEX_DEV_API_KEY=' "$ENVFILE" | cut -d= -f2
        else
            var="OCIDEX_DEV_KEY_$(printf '%s' "$2" | tr '[:lower:]' '[:upper:]')"
            var="${var}_$(printf '%s' "${3:-rw}" | tr '[:lower:]' '[:upper:]')"
            grep "^$var=" "$ENVFILE" | cut -d= -f2 \
                || die "no key $var in $ENVFILE"
        fi
        ;;
    reset)
        stop_all
        rm -rf "$DEV"
        log "removed $DEV — next 'up' starts from an empty database"
        ;;
    *) die "usage: dev-auth.sh [up|down|status|key [persona [rw|ro]]|fixtures|reset]" ;;
esac
