#!/bin/sh
# Builds the release archives into dist/: one per platform, plus checksums.txt.
#   scripts/build-release.sh v0.1.0
# The tag must match the version in internal/version, so a binary built from
# a source download reports the same version as the release.
set -eu

tag=${1:?usage: scripts/build-release.sh vX.Y.Z}
version=${tag#v}

source_version=$(sed -n 's/^var Version = "\(.*\)"$/\1/p' internal/version/version.go)
if [ "$version" != "$source_version" ]; then
	echo "tag $tag does not match internal/version ($source_version)" >&2
	exit 1
fi

rm -rf build dist
mkdir -p build dist

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name="inbound-gate_${version}_${os}_${arch}"
	ext=""
	[ "$os" = windows ] && ext=".exe"

	mkdir -p "build/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X github.com/armanfatemi/inbound-gate/internal/version.Version=$tag" \
		-o "build/$name/gate$ext" ./cmd/gate
	cp LICENSE README.md "build/$name/"

	if [ "$os" = windows ]; then
		(cd build && zip -qr "../dist/$name.zip" "$name")
	else
		tar -C build -czf "dist/$name.tar.gz" "$name"
	fi
	echo "built dist/$name"
done

if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
(cd dist && $sum -- *.tar.gz *.zip >checksums.txt)
echo "wrote dist/checksums.txt"
