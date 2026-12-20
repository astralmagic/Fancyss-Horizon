#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

UPX5="${UPX5:-upx-5.0.2}"
UPX4="${UPX4:-upx-4.2.4}"
RELEASES_API_URL="${RELEASES_API_URL:-${API_URL:-https://api.github.com/repos/Itsusinn/tuic/releases?per_page=30}}"
TARGET_TAG="${TARGET_TAG:-${1:-}}"
RELEASE_JSON_FILE="${RELEASE_JSON_FILE:-}"
DRY_RUN_RESOLVE="${DRY_RUN_RESOLVE:-0}"
FORCE_REDOWNLOAD="${FORCE_REDOWNLOAD:-0}"
ALLOW_UNSTABLE_TUIC="${ALLOW_UNSTABLE_TUIC:-0}"
ALLOW_TUIC_V2="${ALLOW_TUIC_V2:-0}"

require_cmd() {
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "error: missing command: $1" >&2
		exit 127
	fi
}

calc_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	else
		python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
	fi
}

verify_local_tuic_dir() {
	local dir="$1"
	python3 - "${dir}" <<'PY'
import hashlib
import os
import re
import sys

d = sys.argv[1]
md5_path = os.path.join(d, "md5sum.txt")
if os.path.islink(d) or not os.path.isdir(d) or os.path.islink(md5_path) or not os.path.isfile(md5_path):
    print(f"error: pinned local tuic directory missing or incomplete: {d}", file=sys.stderr)
    sys.exit(1)

expected = {}
with open(md5_path, "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{32})\s+\*?(.+)$", line)
        if not m:
            print(f"error: malformed md5sum entry in {md5_path}: {line}", file=sys.stderr)
            sys.exit(1)
        fname = m.group(2).strip()
        if fname in expected:
            print(f"error: duplicate md5sum entry in {md5_path}: {fname}", file=sys.stderr)
            sys.exit(1)
        expected[fname] = m.group(1).lower()

required = ("tuic-client_arm64", "tuic-client_armv7")
for name in required:
    if name not in expected:
        print(f"error: missing {name} entry in {md5_path}", file=sys.stderr)
        sys.exit(1)

for name, want in expected.items():
    if "/" in name or "\\" in name or name in (".", ".."):
        print(f"error: unsafe filename in {md5_path}: {name}", file=sys.stderr)
        sys.exit(1)
    fpath = os.path.join(d, name)
    if not os.path.isfile(fpath) or os.path.islink(fpath):
        print(f"error: missing local tuic binary: {fpath}", file=sys.stderr)
        sys.exit(1)
    if name in required:
        if not os.access(fpath, os.X_OK):
            print(f"error: local tuic binary is not executable: {fpath}", file=sys.stderr)
            sys.exit(1)
        if os.path.getsize(fpath) <= 0:
            print(f"error: local tuic binary is empty: {fpath}", file=sys.stderr)
            sys.exit(1)
    h = hashlib.md5()
    with open(fpath, "rb") as bf:
        for chunk in iter(lambda: bf.read(65536), b""):
            h.update(chunk)
    got = h.hexdigest().lower()
    if got != want:
        print(f"error: local md5 mismatch for {fpath}: expected {want}, got {got}", file=sys.stderr)
        sys.exit(1)
PY
}

read_latest_pin() {
	if [ -L "latest.txt" ]; then
		echo "error: latest.txt must not be a symlink" >&2
		exit 1
	fi
	[ -f "latest.txt" ] || return 0
	python3 - <<'PY'
import sys
with open("latest.txt", "r", encoding="utf-8") as fh:
    val = fh.read().strip()
if any(ch.isspace() for ch in val):
    print(f"error: latest.txt contains internal whitespace: {val!r}", file=sys.stderr)
    sys.exit(1)
sys.stdout.write(val)
PY
}

write_latest_pin() {
	local val="$1"
	local cur="" tmp_pin=""
	if [ -L "latest.txt" ] || { [ -e "latest.txt" ] && [ ! -f "latest.txt" ]; }; then
		echo "error: refusing to overwrite non-regular latest.txt" >&2
		exit 1
	fi
	if [ -f "latest.txt" ]; then
		cur="$(cat latest.txt)"
		if [ "${cur}" = "${val}" ]; then
			return 0
		fi
	fi
	tmp_pin="$(mktemp "${SCRIPT_DIR}/.latest.txt.XXXXXX")"
	printf '%s' "${val}" > "${tmp_pin}"
	chmod 0644 "${tmp_pin}"
	mv -f "${tmp_pin}" "${SCRIPT_DIR}/latest.txt"
}

reuse_local_pinned_v1() {
	local pinned="${1:-}"
	if [ -z "${pinned}" ]; then
		pinned="$(read_latest_pin)"
	fi
	if [ -z "${pinned}" ]; then
		echo "error: upstream has no compatible stable v1 tuic release and no local latest.txt pin exists" >&2
		exit 1
	fi
	case "${pinned}" in
	v1.[0-9]*.[0-9]*)
		if ! printf '%s\n' "${pinned}" | grep -Eq '^v1\.[0-9]+\.[0-9]+$'; then
			echo "error: pinned local tuic release is not a stable v1 tag: ${pinned}" >&2
			exit 1
		fi
		;;
	*)
		echo "error: pinned local tuic release is not a stable v1 tag: ${pinned}" >&2
		exit 1
		;;
	esac
	verify_local_tuic_dir "${pinned}" || exit 1
	if [ "${DRY_RUN_RESOLVE}" = "1" ]; then
		printf 'TAG=%s\n' "${pinned}"
		printf 'OUT_DIR=%s\n' "${pinned}"
		printf 'SOURCE=local_pinned\n'
		exit 0
	fi
	write_latest_pin "${pinned}"
	echo "reusing verified pinned local v1 tuic release: ${SCRIPT_DIR}/${pinned}"
	exit 0
}

require_cmd python3
if [ -z "${RELEASE_JSON_FILE}" ]; then
	require_cmd curl
fi

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "${TMP_DIR}"; }
trap cleanup EXIT

echo "fetching tuic release info ..." >&2
if [ -n "${RELEASE_JSON_FILE}" ]; then
	JSON_FILE="${RELEASE_JSON_FILE}"
else
	CURL_API_ARGS=(-fsSL --retry 3 --retry-delay 1 -H "Accept: application/vnd.github+json")
	if [ -n "${GITHUB_TOKEN:-}" ]; then
		CURL_API_ARGS+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
	fi
	curl "${CURL_API_ARGS[@]}" -o "${TMP_DIR}/releases.json" "${RELEASES_API_URL}"
	JSON_FILE="${TMP_DIR}/releases.json"
fi

META_LINES="$(
	JSON_FILE="${JSON_FILE}" \
	TARGET_TAG="${TARGET_TAG}" \
	ALLOW_UNSTABLE_TUIC="${ALLOW_UNSTABLE_TUIC}" \
	ALLOW_TUIC_V2="${ALLOW_TUIC_V2}" \
	python3 - <<'PY'
import json
import os
import re
import sys

with open(os.environ["JSON_FILE"], "r", encoding="utf-8") as fh:
    raw = json.load(fh)
if isinstance(raw, dict):
    if not (raw.get("tag_name") or "").strip():
        msg = raw.get("message") or "missing tag_name"
        print(f"error: invalid upstream tuic release payload: {msg}", file=sys.stderr)
        sys.exit(1)
    releases = [raw]
elif isinstance(raw, list):
    if not raw or not all(isinstance(r, dict) for r in raw):
        print("error: invalid or empty upstream tuic releases payload", file=sys.stderr)
        sys.exit(1)
    if not any((r.get("tag_name") or "").strip() for r in raw):
        print("error: upstream tuic releases payload contains no tagged releases", file=sys.stderr)
        sys.exit(1)
    releases = raw
else:
    print("error: unexpected upstream tuic releases JSON type", file=sys.stderr)
    sys.exit(1)
target_tag = os.environ.get("TARGET_TAG", "").strip()
allow_unstable = os.environ.get("ALLOW_UNSTABLE_TUIC", "0") == "1"
allow_v2 = os.environ.get("ALLOW_TUIC_V2", "0") == "1"

unstable_re = re.compile(r"(?i)(?:-(?:dev|rc|alpha|beta|nightly)|^nightly)")
stable_v1_re = re.compile(r"^v1\.[0-9]+\.[0-9]+$")
any_ver_re = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")

def is_valid_release(rel):
    tag = (rel.get("tag_name") or "").strip()
    if not tag:
        return False, "empty tag"
    if rel.get("draft"):
        return False, f"draft release: {tag}"
    if not allow_unstable:
        if rel.get("prerelease"):
            return False, f"prerelease skipped: {tag}"
        if unstable_re.search(tag):
            return False, f"unstable tag rejected: {tag}"
    if not allow_v2:
        if not stable_v1_re.match(tag):
            return False, f"incompatible non-v1 tuic tag skipped: {tag}"
    else:
        if not any_ver_re.match(tag) and not allow_unstable:
            return False, f"non-semver tag skipped: {tag}"
    return True, ""

chosen = None
if target_tag:
    for rel in releases:
        if (rel.get("tag_name") or "").strip() == target_tag:
            ok, reason = is_valid_release(rel)
            if not ok:
                print(f"error: requested tuic release {target_tag} rejected ({reason})", file=sys.stderr)
                sys.exit(1)
            chosen = rel
            break
    if chosen is None:
        if not allow_v2 and stable_v1_re.match(target_tag):
            print("FALLBACK_LOCAL_V1")
            print(target_tag)
            print("")
            print("")
            print("")
            sys.exit(0)
        print(f"error: requested tuic release not found: {target_tag}", file=sys.stderr)
        sys.exit(1)
else:
    for rel in releases:
        ok, _ = is_valid_release(rel)
        if ok:
            chosen = rel
            break
    if chosen is None:
        if not allow_v2:
            print("FALLBACK_LOCAL_V1")
            print("")
            print("")
            print("")
            print("")
            sys.exit(0)
        print("error: no compatible stable tuic release found", file=sys.stderr)
        sys.exit(1)

tag = chosen["tag_name"].strip()
assets = {a.get("name"): a for a in chosen.get("assets", []) if a.get("name")}
arm64 = assets.get("tuic-client-aarch64-linux-musl")
armv7 = assets.get("tuic-client-armv7-linux-musl")
if not arm64 or not armv7:
    print(f"error: missing required assets in tuic release {tag}", file=sys.stderr)
    sys.exit(1)

def parse_sha256(asset):
    digest = (asset.get("digest") or "").strip()
    if digest.startswith("sha256:"):
        val = digest.split(":", 1)[1].strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", val):
            return val
    return ""

url64 = (arm64.get("browser_download_url") or "").strip()
urlv7 = (armv7.get("browser_download_url") or "").strip()
sha64 = parse_sha256(arm64)
shav7 = parse_sha256(armv7)
if not url64 or not urlv7:
    print(f"error: failed to locate one or more tuic-client asset download urls for {tag}", file=sys.stderr)
    sys.exit(1)

print(tag)
print(url64)
print(sha64)
print(urlv7)
print(shav7)
PY
)"

{
	IFS= read -r TAG || true
	IFS= read -r URL_ARM64 || true
	IFS= read -r SHA256_ARM64 || true
	IFS= read -r URL_ARMV7 || true
	IFS= read -r SHA256_ARMV7 || true
} <<EOF
${META_LINES}
EOF

if [ "${TAG}" = "FALLBACK_LOCAL_V1" ]; then
	if [ "${FORCE_REDOWNLOAD}" = "1" ]; then
		echo "error: upstream has no compatible stable v1 tuic release and FORCE_REDOWNLOAD=1 forbids local reuse" >&2
		exit 1
	fi
	reuse_local_pinned_v1 "${URL_ARM64}"
fi

if [ -z "${TAG}" ] || [ -z "${URL_ARM64}" ] || [ -z "${URL_ARMV7}" ]; then
	echo "error: failed to parse release metadata" >&2
	exit 1
fi

VER="${TAG#v}"
OUT_DIR="v${VER}"

if [ "${DRY_RUN_RESOLVE}" = "1" ]; then
	printf 'TAG=%s\n' "${TAG}"
	printf 'OUT_DIR=%s\n' "${OUT_DIR}"
	printf 'URL_ARM64=%s\n' "${URL_ARM64}"
	printf 'SHA256_ARM64=%s\n' "${SHA256_ARM64}"
	printf 'URL_ARMV7=%s\n' "${URL_ARMV7}"
	printf 'SHA256_ARMV7=%s\n' "${SHA256_ARMV7}"
	exit 0
fi

ASSET_ARM64="tuic-client-aarch64-linux-musl"
ASSET_ARMV7="tuic-client-armv7-linux-musl"

if [ -d "${OUT_DIR}" ] && [ "${FORCE_REDOWNLOAD}" != "1" ]; then
	verify_local_tuic_dir "${OUT_DIR}" || exit 1
	echo "already exists (verified): ${SCRIPT_DIR}/${OUT_DIR}"
	write_latest_pin "${OUT_DIR}"
	exit 0
fi

if ! printf '%s\n' "${SHA256_ARM64}" | grep -Eq '^[0-9a-f]{64}$' || ! printf '%s\n' "${SHA256_ARMV7}" | grep -Eq '^[0-9a-f]{64}$'; then
	echo "error: missing or invalid sha256 digest for one or more tuic-client assets (${TAG})" >&2
	exit 1
fi

require_cmd curl
require_cmd md5sum
require_cmd "${UPX5}"
require_cmd "${UPX4}"

echo "selected tuic release: ${TAG}"
echo "downloading ${ASSET_ARM64} ..."
curl -fL --retry 3 --retry-delay 1 --progress-bar -o "${TMP_DIR}/tuic-client_arm64" "${URL_ARM64}"
echo "downloading ${ASSET_ARMV7} ..."
curl -fL --retry 3 --retry-delay 1 --progress-bar -o "${TMP_DIR}/tuic-client_armv7" "${URL_ARMV7}"

actual64="$(calc_sha256 "${TMP_DIR}/tuic-client_arm64")"
if [ "${actual64}" != "${SHA256_ARM64}" ]; then
	echo "error: sha256 mismatch for ${ASSET_ARM64}: expected ${SHA256_ARM64}, got ${actual64}" >&2
	exit 1
fi
echo "verified sha256: ${ASSET_ARM64} (${actual64})"

actualv7="$(calc_sha256 "${TMP_DIR}/tuic-client_armv7")"
if [ "${actualv7}" != "${SHA256_ARMV7}" ]; then
	echo "error: sha256 mismatch for ${ASSET_ARMV7}: expected ${SHA256_ARMV7}, got ${actualv7}" >&2
	exit 1
fi
echo "verified sha256: ${ASSET_ARMV7} (${actualv7})"

chmod +x "${TMP_DIR}/tuic-client_arm64" "${TMP_DIR}/tuic-client_armv7"

mkdir -p "${OUT_DIR}"
cp -f "${TMP_DIR}/tuic-client_arm64" "${OUT_DIR}/tuic-client_arm64"
cp -f "${TMP_DIR}/tuic-client_armv7" "${OUT_DIR}/tuic-client_armv7"

echo "compressing with ${UPX5}: tuic-client_arm64"
"${UPX5}" --lzma --ultra-brute "${OUT_DIR}/tuic-client_arm64"
echo "compressing with ${UPX4}: tuic-client_armv7"
"${UPX4}" --lzma --ultra-brute "${OUT_DIR}/tuic-client_armv7"

"${UPX5}" -t "${OUT_DIR}/tuic-client_arm64" >/dev/null
"${UPX4}" -t "${OUT_DIR}/tuic-client_armv7" >/dev/null

(cd "${OUT_DIR}" && md5sum tuic-client_arm64 tuic-client_armv7 > md5sum.txt)

write_latest_pin "${OUT_DIR}"
echo "done: ${SCRIPT_DIR}/${OUT_DIR}"
