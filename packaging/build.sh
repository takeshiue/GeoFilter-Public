#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
version=$(sed -nE 's/^VERSION = "v([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' tools/geoip-web.py)
test -n "$version"
revision=${PACKAGE_REVISION:-$(sed -nE 's/^Release:[[:space:]]+([0-9]+)$/\1/p' packaging/geofilter.spec)}
case "$revision" in
    ''|*[!0-9]*) echo "PACKAGE_REVISION must contain digits." >&2; exit 2 ;;
esac
output=${PACKAGE_OUTPUT:-$PWD/.tmp/packages}
mkdir -p "$output"
build=$(mktemp -d)
trap 'find "$build" -depth -delete' EXIT

case "${1:-}" in
    deb)
        stage=$build/package
        metadata=$stage/DEBIAN
        mkdir -p "$metadata"
        sh packaging/stage.sh "$stage" /usr/bin/python3 /usr/lib/systemd/system
        sed "s/@VERSION@/$version-$revision/" packaging/debian/control > "$metadata/control"
        install -m 0644 packaging/debian/conffiles "$metadata/"
        install -m 0755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$metadata/"
        gzip -9n "$stage/usr/share/man/man8/geofilter.8" "$stage/usr/share/man/ja/man8/geofilter.8"
        sed "s/@VERSION@/$version-$revision/" packaging/debian/changelog > "$stage/usr/share/doc/geofilter/changelog.Debian"
        gzip -9n "$stage/usr/share/doc/geofilter/changelog.Debian"
        mv "$stage/usr/share/doc/geofilter/LICENSE" "$stage/usr/share/doc/geofilter/copyright"
        ln -s copyright "$stage/usr/share/doc/geofilter/LICENSE"
        dpkg-deb --root-owner-group --build "$stage" "$output/geofilter_${version}-${revision}_all.deb"
        ;;
    rpm)
        mkdir -p "$build/SOURCES"
        source=$build/geofilter-$version
        mkdir -p "$source/tools"
        cp LICENSE "$source/"
        cp tools/geoip-web.py tools/geofilter_*.py tools/geofilter.example.toml "$source/tools/"
        cp -R packaging "$source/"
        tar -C "$build" -czf "$build/SOURCES/geofilter-$version.tar.gz" "geofilter-$version"
        sed -e "s/^Version:.*/Version:        $version/" \
            -e "s/^Release:.*/Release:        $revision/" \
            packaging/geofilter.spec > "$build/geofilter.spec"
        rpmbuild -ba --define "_topdir $build" "$build/geofilter.spec"
        find "$build/RPMS" "$build/SRPMS" -name '*.rpm' -exec cp {} "$output/" \;
        ;;
    *) echo "Usage: sh packaging/build.sh deb|rpm" >&2; exit 2 ;;
esac
