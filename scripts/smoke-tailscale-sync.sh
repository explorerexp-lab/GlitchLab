#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8080}"
BASE_URL="${BASE_URL%/}"

TMP_DIR=""
cleanup() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$file" | awk '{print $1}'
    else
        echo "ERROR: no sha256 tool found (need sha256sum, shasum, or openssl)" >&2
        return 1
    fi
}

echo "1. Checking sync-server health at ${BASE_URL}/healthz ..."
health_resp="$(curl -fsS "${BASE_URL}/healthz")"
echo "   ${health_resp}"

echo "2. Checking unauthenticated /v1/ops returns 401 ..."
unauth_code="$(curl -sS -o /dev/null -w "%{http_code}" "${BASE_URL}/v1/ops")"
if [[ "${unauth_code}" != "401" ]]; then
    echo "ERROR: expected HTTP 401 for unauthenticated GET /v1/ops, got ${unauth_code}" >&2
    exit 1
fi
echo "   OK: unauthenticated GET /v1/ops returned 401."

if [[ -z "${VAULTNOTES_TOKEN:-}" ]]; then
    echo "SKIP: VAULTNOTES_TOKEN is not set; skipping authenticated API checks."
    echo "OK: unauthenticated smoke checks passed."
    exit 0
fi

AUTH_HEADER="Authorization: Bearer ${VAULTNOTES_TOKEN}"

echo "3. Checking POST /v1/ops ..."
if [[ -n "${VAULTNOTES_OP_JSON:-}" ]]; then
    TMP_DIR="$(mktemp -d)"
    push_body="${TMP_DIR}/push_ops.json"
    push_code="$(curl -sS -o "${push_body}" -w "%{http_code}" \
        -X POST \
        -H "${AUTH_HEADER}" \
        -H "Content-Type: application/json" \
        --data "${VAULTNOTES_OP_JSON}" \
        "${BASE_URL}/v1/ops")"
    if [[ "${push_code}" != "200" ]]; then
        echo "ERROR: POST /v1/ops returned HTTP ${push_code}: $(cat "${push_body}")" >&2
        exit 1
    fi
    echo "   OK: POST /v1/ops returned 200: $(cat "${push_body}")"
else
    echo "   SKIP: VAULTNOTES_OP_JSON is not set (POST /v1/ops requires a PushOpsRequest JSON payload with an Ed25519 signature over canonical_op_signing_bytes)."
fi

echo "4. Checking GET /v1/ops?since=0&limit=10 ..."
pull_resp="$(curl -fsS -H "${AUTH_HEADER}" "${BASE_URL}/v1/ops?since=0&limit=10")"
echo "   OK: GET /v1/ops returned: ${pull_resp}"

echo "5. Checking PUT/GET /v1/blobs/{sha256} round-trip ..."
if [[ -z "${TMP_DIR}" ]]; then
    TMP_DIR="$(mktemp -d)"
fi
blob_up="${TMP_DIR}/blob_up.bin"
blob_down="${TMP_DIR}/blob_down.bin"
printf 'vaultnotes-smoke-blob-%s-%s\n' "$(date -u +%Y%m%dT%H%M%SZ)" "$$" > "${blob_up}"
expected_sha256="$(compute_sha256 "${blob_up}")"

put_code="$(curl -sS -o /dev/null -w "%{http_code}" \
    -X PUT \
    -H "${AUTH_HEADER}" \
    -H "Content-Type: application/octet-stream" \
    --data-binary "@${blob_up}" \
    "${BASE_URL}/v1/blobs/${expected_sha256}")"
if [[ "${put_code}" != "201" && "${put_code}" != "200" ]]; then
    echo "ERROR: PUT /v1/blobs/${expected_sha256} returned HTTP ${put_code}" >&2
    exit 1
fi

get_code="$(curl -sS -o "${blob_down}" -w "%{http_code}" \
    -H "${AUTH_HEADER}" \
    "${BASE_URL}/v1/blobs/${expected_sha256}")"
if [[ "${get_code}" != "200" ]]; then
    echo "ERROR: GET /v1/blobs/${expected_sha256} returned HTTP ${get_code}" >&2
    exit 1
fi

actual_sha256="$(compute_sha256 "${blob_down}")"
if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
    echo "ERROR: blob SHA-256 mismatch: expected ${expected_sha256}, got ${actual_sha256}" >&2
    exit 1
fi
echo "   OK: blob round-trip verified (sha256=${actual_sha256})."

echo "6. Checking POST /v1/devices/revoke ..."
if [[ -n "${VAULTNOTES_REVOKE_DEVICE_B64:-}" ]]; then
    if command -v jq >/dev/null 2>&1; then
        revoke_payload="$(jq -nc --arg id "${VAULTNOTES_REVOKE_DEVICE_B64}" '{device_id_b64: $id}')"
    else
        escaped_id="${VAULTNOTES_REVOKE_DEVICE_B64//\\/\\\\}"
        escaped_id="${escaped_id//\"/\\\"}"
        revoke_payload="{\"device_id_b64\":\"${escaped_id}\"}"
    fi
    revoke_body="${TMP_DIR}/revoke.json"
    revoke_code="$(curl -sS -o "${revoke_body}" -w "%{http_code}" \
        -X POST \
        -H "${AUTH_HEADER}" \
        -H "Content-Type: application/json" \
        --data "${revoke_payload}" \
        "${BASE_URL}/v1/devices/revoke")"
    if [[ "${revoke_code}" != "200" ]]; then
        echo "ERROR: POST /v1/devices/revoke returned HTTP ${revoke_code}: $(cat "${revoke_body}")" >&2
        exit 1
    fi
    echo "   OK: POST /v1/devices/revoke returned 200: $(cat "${revoke_body}")"
else
    echo "   SKIP: VAULTNOTES_REVOKE_DEVICE_B64 is not set (set explicitly to test device revocation without revoking the caller device)."
fi

echo "OK: all executed sync-server smoke checks passed."
