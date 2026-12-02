#!/usr/bin/env bash
# Generate $CODEX_HOME/config.toml from template + environment variables.
#   Usage: config_codex.sh [template] [output]
#     template  defaults to /app/configs/codex.template.toml
#     output    defaults to $CODEX_HOME/config.toml
set -e

TEMPLATE_FILE="${1:-/app/configs/codex.template.toml}"
OUTPUT_DIR="${CODEX_HOME:-$HOME/.codex}"
OUTPUT_FILE="${2:-$OUTPUT_DIR/config.toml}"

# -------------------------
# Defaults
# -------------------------
: "${CODEX_MEDIUM_MODEL:=gpt-5-codex}"
: "${CODEX_REASONING_EFFORT:=medium}"
: "${CODEX_WIRE_API:=responses}"
: "${CODEX_BASE_URL:=https://api.openai.com/v1}"

CODEX_DAYBREAK_SETTING="# Daybreak uses the CLI default unless explicitly configured."
case "${CODEX_CYBER_ACCESS_PROGRAM:-}" in
  "") ;;
  standard) CODEX_DAYBREAK_SETTING="daybreak = false" ;;
  daybreak_blue | daybreak_red)
    CODEX_DAYBREAK_SETTING="daybreak = true"
    ;;
  *)
    echo "ERROR: CODEX_CYBER_ACCESS_PROGRAM must be standard, daybreak_blue or daybreak_red" >&2
    exit 1
    ;;
esac
if [ -n "${CODEX_CYBER_ACCESS_PROGRAM:-}" ] && [ "$CODEX_WIRE_API" != responses ]; then
  echo "ERROR: CODEX_CYBER_ACCESS_PROGRAM requires CODEX_WIRE_API=responses" >&2
  exit 1
fi

# Normalise the base URL. Strip surrounding whitespace FIRST: a stray space or a
# CR from a CRLF .env otherwise gets baked into config.toml and defeats the /v1
# check below — e.g. ".../openai/v1 " fails the "*/v1" glob, so "/v1" is appended
# a second time, yielding ".../openai/v1 /v1/responses" and a 404.
CODEX_BASE_URL="${CODEX_BASE_URL#"${CODEX_BASE_URL%%[![:space:]]*}"}"
CODEX_BASE_URL="${CODEX_BASE_URL%"${CODEX_BASE_URL##*[![:space:]]}"}"
# Codex posts to {base_url}/responses, so the version path must be present.
case "$CODEX_BASE_URL" in
  */v1 | */v1/ ) : ;;
  * ) CODEX_BASE_URL="${CODEX_BASE_URL%/}/v1" ;;
esac
export CODEX_BASE_URL

if [ ! -f "$TEMPLATE_FILE" ]; then
  echo "ERROR: template not found: $TEMPLATE_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
if [ "${VIGILO_CODEX_AUTH:-}" = chatgpt_plan ]; then
  # The white-box CLI uses its signed-in ChatGPT session. The grey-box worker
  # uses the separate, scoped OAuth plan token through the internal broker.
  if [ "$CODEX_WIRE_API" != responses ]; then
    echo "ERROR: ChatGPT plan requires CODEX_WIRE_API=responses" >&2
    exit 1
  fi
  rm -f "$OUTPUT_FILE"
  printf 'model = "%s"\nmodel_reasoning_effort = "%s"\n%s\n' \
    "$CODEX_MEDIUM_MODEL" "$CODEX_REASONING_EFFORT" "$CODEX_DAYBREAK_SETTING" > "$OUTPUT_FILE"
  chmod 0644 "$OUTPUT_FILE"
  echo "Codex ChatGPT config generated: $OUTPUT_FILE"
  exit 0
fi
# The container entrypoint renders this file as root before dropping to the scanner
# user, and the grey-box wrapper renders it again as scanner: remove the old copy
# first (the directory is world-writable) so the second render can replace it.
rm -f "$OUTPUT_FILE"
cp "$TEMPLATE_FILE" "$OUTPUT_FILE"

# Replace ${VAR} references with environment values.
for var in CODEX_BASE_URL CODEX_WIRE_API CODEX_REASONING_EFFORT \
           CODEX_MEDIUM_MODEL CODEX_DAYBREAK_SETTING; do
  value="${!var}"
  value_escaped=$(printf '%s' "$value" | sed 's/[\/&]/\\&/g')
  sed -i "s|\${$var}|$value_escaped|g" "$OUTPUT_FILE" 2>/dev/null || \
  sed -i '' "s|\${$var}|$value_escaped|g" "$OUTPUT_FILE"
done

if [ -n "${CODEX_CYBER_ACCESS_PROGRAM:-}" ]; then
  # The custom provider needs a catalog to discover this project's cyber access.
  # A gateway using its own credentials must expose an authenticated catalog route.
  catalog="${CODEX_MODEL_CATALOG_URL:-https://chatgpt.com/backend-api/codex/models}"
  catalog="$(printf '%s' "$catalog" | sed 's/\\/\\\\/g; s/"/\\"/g')"
  # Without requires_openai_auth, Codex's account check rejects Daybreak even
  # though env_key authenticates inference and catalog requests successfully.
  printf '\nmodel_catalog_url = "%s"\ncapabilities.cyber_access_programs = true\nrequires_openai_auth = true\n' \
    "$catalog" >> "$OUTPUT_FILE"
fi

# Always readable by the agent user, whoever rendered it (the entrypoint renders it
# as root; a root-run `docker exec` would otherwise leave it root-only). It holds
# no secret: the API key is read from the environment (env_key in the template).
chmod 0644 "$OUTPUT_FILE" 2>/dev/null || true

echo "Codex config generated: $OUTPUT_FILE"
