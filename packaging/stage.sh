#!/bin/sh
set -eu

stage=$1
python=$2
systemd_dir=$3

install -d "$stage/usr/bin" "$stage/usr/lib/geofilter" "$stage/etc/geofilter" "$stage$systemd_dir" \
    "$stage/usr/share/man/man8" "$stage/usr/share/man/ja/man8" "$stage/usr/share/doc/geofilter"
sed "1c#!$python" tools/geoip-web.py > "$stage/usr/lib/geofilter/geofilter"
chmod 0755 "$stage/usr/lib/geofilter/geofilter"
install -m 0644 tools/geofilter_*.py "$stage/usr/lib/geofilter/"
ln -s ../lib/geofilter/geofilter "$stage/usr/bin/geofilter"
install -m 0640 tools/geofilter.example.toml "$stage/etc/geofilter/config.toml"
install -Dm 0644 tools/geofilter.example.toml "$stage/usr/share/doc/geofilter/examples/config.toml"
install -m 0644 packaging/*.service packaging/*.timer "$stage$systemd_dir/"
install -m 0644 packaging/geofilter.8 "$stage/usr/share/man/man8/"
install -m 0644 packaging/geofilter.ja.8 "$stage/usr/share/man/ja/man8/geofilter.8"
install -m 0644 LICENSE "$stage/usr/share/doc/geofilter/"
