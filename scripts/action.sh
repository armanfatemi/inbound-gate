#!/usr/bin/env bash
# Runs the GitHub Action (action.yml): gets the gate binary, checks the event
# and sets the step's outputs.
#
# Fails closed: the outputs say "do not deliver" until the gate has decided,
# and any error ends the step with a failure. Nothing here prints text from
# the event, because the runner acts on commands printed to the log.
set -euo pipefail

repo=https://github.com/armanfatemi/inbound-gate

cat >>"$GITHUB_OUTPUT" <<'OUT'
deliver=false
action=error
rule=
reason=the gate did not reach a decision
min-trust=unknown
envelope-path=
destination=
OUT

decided=false
on_exit() {
	code=$?
	if [ "$decided" = false ]; then
		[ "$code" -ne 0 ] || code=1
		printf '\n<h3>Inbound Gate</h3>\n<p><strong>Error: no decision was made, so the event must not go to the agent.</strong> See the step log.</p>\n\n' >>"$GITHUB_STEP_SUMMARY" || true
	fi
	exit "$code"
}
trap on_exit EXIT

fail() {
	echo "::error title=Inbound Gate::$1"
	exit 1
}

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum <"$1"; else shasum -a 256 <"$1"; fi | cut -d ' ' -f 1
}

fetch() {
	curl -fsSL --proto '=https' --retry 3 --max-time 300 -o "$2" "$1"
}

# download TAG: fetches that release for this runner and checks it.
download() {
	local tag=$1 os arch ext=tar.gz name want
	case "$RUNNER_OS" in
	Linux) os=linux ;;
	macOS) os=darwin ;;
	Windows) os=windows ext=zip ;;
	*) fail "there is no release for this runner's operating system" ;;
	esac
	case "$RUNNER_ARCH" in
	X64) arch=amd64 ;;
	ARM64) arch=arm64 ;;
	*) fail "there is no release for this runner's architecture" ;;
	esac
	name="inbound-gate_${tag#v}_${os}_${arch}"
	echo "Downloading $name.$ext from release $tag"
	fetch "$repo/releases/download/$tag/checksums.txt" "$dir/checksums.txt" ||
		fail "could not download checksums.txt of release $tag; does the release exist?"
	fetch "$repo/releases/download/$tag/$name.$ext" "$dir/$name.$ext" ||
		fail "could not download $name.$ext from release $tag"

	want=$(awk -v f="$name.$ext" '$2 == f { print $1 }' "$dir/checksums.txt")
	[[ $want =~ ^[0-9a-f]{64}$ ]] || fail "checksums.txt has no single entry for $name.$ext"
	[ "$(sha256 "$dir/$name.$ext")" = "$want" ] || fail "$name.$ext does not match its checksum"

	if [ "$ext" = zip ]; then
		unzip -q "$dir/$name.zip" "$name/gate.exe" -d "$dir"
		gate="$dir/$name/gate.exe"
	else
		tar -xzf "$dir/$name.tar.gz" -C "$dir" "$name/gate"
		gate="$dir/$name/gate"
	fi
}

# build compiles the source this action was loaded from.
build() {
	command -v go >/dev/null ||
		fail "building the gate needs Go: add actions/setup-go before this step, or set version to a release"
	gate="$dir/gate"
	[ "$RUNNER_OS" != Windows ] || gate="$gate.exe"
	echo "Building the gate from source at $GITHUB_ACTION_PATH"
	(
		cd "$GITHUB_ACTION_PATH"
		unset GOOS GOARCH
		GOFLAGS='' GOWORK=off GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -buildvcs=false \
			-ldflags "-X github.com/armanfatemi/inbound-gate/internal/version.Version=v$source_version-source" \
			-o "$gate" ./cmd/gate
	) || fail "building the gate from source failed"
}

case "$GATE_INPUT_FAIL_ON_HOLD" in
true | false) ;;
*) fail "fail-on-hold must be true or false" ;;
esac

# A fresh directory per use, outside the workspace.
temp=$RUNNER_TEMP
if [ "$RUNNER_OS" = Windows ]; then temp=$(cygpath -u "$temp"); fi
dir=$(mktemp -d "$temp/inbound-gate.XXXXXX")

source_version=$(sed -n 's/^var Version = "\(.*\)"$/\1/p' "$GITHUB_ACTION_PATH/internal/version/version.go" | tr -d '\r')
version=$GATE_INPUT_VERSION
if [ "$version" = auto ] || [ -z "$version" ]; then
	# Only a release tag that matches the source is known to be that
	# release. Commits and branches may differ from it.
	version=source
	if [ -n "$source_version" ] && [ "$GATE_ACTION_REF" = "v$source_version" ]; then version=$GATE_ACTION_REF; fi
fi
if [ "$version" = source ]; then
	build
elif [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
	download "$version"
else
	fail "version must be auto, source or a release tag such as v0.2.0"
fi

"$gate" check -h >/dev/null 2>&1 ||
	fail "this gate ($version) does not run or has no check command; the v0.1.x releases do not have it. Use a later release or version: source"

args=(--config "$GATE_INPUT_CONFIG" --source "$GATE_INPUT_SOURCE" --envelope "$dir/envelope.json" --summary "$GITHUB_STEP_SUMMARY"
	--event-name "${GATE_INPUT_EVENT_NAME:-$GITHUB_EVENT_NAME}" --event-path "${GATE_INPUT_EVENT_PATH:-$GITHUB_EVENT_PATH}")
code=0
"$gate" check "${args[@]}" >"$dir/decision" || code=$?
case "$code" in
0 | 3) ;;
*) fail "the gate could not decide (exit $code); the event must not go to the agent" ;;
esac
# On Windows the runner accepts \n line endings, which is what gate prints.
cat "$dir/decision" >>"$GITHUB_OUTPUT"
decided=true
cat "$dir/decision"

if [ "$code" -ne 0 ]; then
	if [ "$GATE_INPUT_FAIL_ON_HOLD" = true ]; then
		echo "::error title=Inbound Gate::the event was not delivered, and fail-on-hold is true"
		exit 1
	fi
	echo "::notice title=Inbound Gate::the event was not delivered; see the job summary"
fi
