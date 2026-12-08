#!/bin/sh
# Grafana signs people in one of two ways, chosen by GRAFANA_SIGN_IN:
#
#   access   Cloudflare Access sits in front and Grafana trusts only its
#            assertions for this team and application. Administrators only.
#   console  People sign in with their Control Center account. Grafana sends
#            each person's own token with every query to the stores' gateway,
#            which decides what that person may read.
#
# Either way, refuse to start rather than fall back to any other login.
set -eu
root_url=${GRAFANA_ROOT_URL:-}
case $root_url in
  https://?*) ;;
  *)
    echo 'Set GRAFANA_ROOT_URL to the HTTPS Grafana hostname.' >&2
    exit 1
    ;;
esac
export GF_SERVER_ROOT_URL="$root_url"

case ${GRAFANA_SIGN_IN:-access} in
  access)
    team=${CF_ACCESS_TEAM_DOMAIN:-}
    aud=${CF_ACCESS_AUD:-}
    case $team in
      '' | *[!a-z0-9-]*)
        echo 'Set CF_ACCESS_TEAM_DOMAIN to the Cloudflare Access team name, the <team> in <team>.cloudflareaccess.com.' >&2
        exit 1
        ;;
    esac
    case $aud in
      '' | *[!a-f0-9]*)
        echo 'Set CF_ACCESS_AUD to the Access application audience (AUD) tag.' >&2
        exit 1
        ;;
    esac
    issuer="https://$team.cloudflareaccess.com"
    export GF_AUTH_JWT_ENABLED=true
    export GF_AUTH_JWT_JWK_SET_URL="$issuer/cdn-cgi/access/certs"
    export GF_AUTH_JWT_EXPECT_CLAIMS="{\"iss\":\"$issuer\",\"aud\":[\"$aud\"]}"
    ;;
  console)
    issuer=${TELEMETRY_TOKEN_ISSUER:-}
    client=${GRAFANA_OAUTH_CLIENT_ID:-}
    secret_file=${GRAFANA_OAUTH_CLIENT_SECRET_FILE:-/run/secrets/grafana-oauth-client-secret}
    stores=${GRAFANA_STORES_URL:-http://vmauth:8427}
    case $issuer in
      # A plain address is for tests on this machine only.
      https://?*/auth/v1 | http://127.0.0.1:*/auth/v1 | http://localhost:*/auth/v1) ;;
      *)
        echo 'Set TELEMETRY_TOKEN_ISSUER to the sign-in service, https://<project>.supabase.co/auth/v1.' >&2
        exit 1
        ;;
    esac
    case $client in
      '' | *[!A-Za-z0-9-]*)
        echo 'Set GRAFANA_OAUTH_CLIENT_ID to the client ID the sign-in service gave Grafana.' >&2
        exit 1
        ;;
    esac
    if [ ! -s "$secret_file" ]; then
      echo "Put the client secret the sign-in service gave Grafana in $secret_file." >&2
      exit 1
    fi
    case $stores in
      http://?*:[0-9]*) ;;
      *)
        echo 'Set GRAFANA_STORES_URL to the gateway in front of the stores, http://<host>:<port>.' >&2
        exit 1
        ;;
    esac
    # Signing in again is automatic, so signing out has to lead somewhere else.
    signout=${GRAFANA_SIGNOUT_URL:-}
    case $signout in
      https://?*) ;;
      *)
        echo "Set GRAFANA_SIGNOUT_URL to the console's HTTPS address, where people land after signing out." >&2
        exit 1
        ;;
    esac
    export GRAFANA_STORES_URL="${stores%/}"
    # The data sources go through the gateway, and nothing may be pointed elsewhere.
    export GF_PATHS_PROVISIONING=/etc/grafana/provisioning-console
    export GF_SECURITY_DATA_SOURCE_PROXY_WHITELIST="${GRAFANA_STORES_URL#http://}"
    export GF_AUTH_JWT_ENABLED=false
    export GF_AUTH_GENERIC_OAUTH_ENABLED=true
    export GF_AUTH_GENERIC_OAUTH_NAME='Control Center'
    export GF_AUTH_GENERIC_OAUTH_AUTO_LOGIN=true
    export GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
    export GF_AUTH_GENERIC_OAUTH_CLIENT_ID="$client"
    export GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET__FILE="$secret_file"
    export GF_AUTH_GENERIC_OAUTH_SCOPES='openid email'
    export GF_AUTH_GENERIC_OAUTH_AUTH_URL="$issuer/oauth/authorize"
    export GF_AUTH_GENERIC_OAUTH_TOKEN_URL="$issuer/oauth/token"
    export GF_AUTH_GENERIC_OAUTH_API_URL="$issuer/oauth/userinfo"
    export GF_AUTH_GENERIC_OAUTH_AUTH_STYLE=InHeader
    export GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
    export GF_AUTH_GENERIC_OAUTH_USE_REFRESH_TOKEN=true
    export GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true
    export GF_AUTH_GENERIC_OAUTH_JWK_SET_URL="$issuer/.well-known/jwks.json"
    export GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=email
    export GF_AUTH_GENERIC_OAUTH_EMAIL_ATTRIBUTE_PATH=email
    # The role comes from the person's token, and nobody gets in without one.
    export GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=grafana_role
    export GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true
    export GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN=false
    export GF_AUTH_SIGNOUT_REDIRECT_URL="$signout"
    # People who are not administrators can edit here. Keep away from them
    # what would let Grafana call other addresses or show data to people who
    # have not signed in.
    export GF_UNIFIED_ALERTING_ENABLED=false
    export GF_SNAPSHOTS_ENABLED=false
    export GF_SNAPSHOTS_EXTERNAL_ENABLED=false
    export GF_PUBLIC_DASHBOARDS_ENABLED=false
    export GF_PLUGINS_PLUGIN_ADMIN_ENABLED=false
    export GF_USERS_ALLOW_ORG_CREATE=false
    ;;
  *)
    echo 'Set GRAFANA_SIGN_IN to access or console.' >&2
    exit 1
    ;;
esac
exec /run.sh "$@"
