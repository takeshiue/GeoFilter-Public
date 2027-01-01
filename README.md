# GeoFilter

[English](README.en.md)

GeoFilter は、Linux サーバーが受け付ける TCP・UDP 通信を、接続元の国や IP アドレスに応じて制限するツールです。指定したポートで接続元を照合し、Linux の nftables で判定します。既存のファイアウォールと併用できます。

## インストール

**Red Hat 系（AlmaLinux 8・9・10 向け）** では、次の1行を実行します。DNF が RPM を取得し、必要な依存パッケージも一緒にインストールします。

> `sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.8.1-2/geofilter-0.8.1-2.noarch.rpm`

導入後、`geofilter --version` で `GeoFilter v0.8.1` と表示されれば完了です。末尾の `-2` はパッケージの改訂番号です。

**Ubuntu 24.04** では、次のコマンドで DEB を取得してインストールできます。

> `curl -fLO https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.8.1-2/geofilter_0.8.1-2_all.deb && sudo apt install ./geofilter_0.8.1-2_all.deb`

[リリースページ](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.8.1-2)には、ソース RPM と各配布ファイルの SHA-256 一覧もあります。

### Ubuntu 26.04.1 LTS で確認した範囲

Ubuntu 向けの配布対象は 24.04 です。26.04.1 は正式サポートの対象外です。2026年12月31日（JST）に公式クラウドイメージを使い、KVM ゲスト2台（amd64、Python 3.14.4）で次の試験を行いました。

| DEB | 確認した内容 |
|---|---|
| 旧公開版 0.6.0-2 | dpkg で新規導入し、初期設定を試験用の4規則に変更。OS 再起動後に規則の復元とホスト宛て通信6件の許可・遮断を確認しました。 |
| 未公開の検証用ビルド 0.7.0-1 → 0.8.1-1 | dpkg で既存設定の保持を指定して更新し、SSH で再接続。UFW とパッケージ外の同期スクリプトを併用し、更新前・更新後・OS 再起動後の各段階でホスト宛て6件と DNAT 転送6件、3段階で計36件を確認しました。0.8.1-1 では署名済みの合成データと短縮したタイマーで定期更新も確認しました。 |

通信試験はゲスト内のネットワーク名前空間から、送信元 IP を直接指定した規則に限り、IPv4 TCP 80・443 番で行いました。26.04.1 での curl と apt による導入、Easy Setup、外部からの接続、実データの取得、Docker、IPv6、UDP は未検証です。

最小構成で使われる文書の除外設定だけを別のルートディレクトリへの `dpkg --unpack` で再現すると、3版とも設定例の別ファイルと man が展開されませんでした。最小構成の OS 自体は未検証です。[v0.8.1-2 の設定例](https://github.com/takeshiue/GeoFilter-Public/blob/v0.8.1-2/tools/geofilter.example.toml)、[旧版 0.6.0-2 の設定例](https://github.com/takeshiue/GeoFilter-Public/blob/v0.6.0-2/tools/geofilter.example.toml)と [main の設定例](https://github.com/takeshiue/GeoFilter-Public/blob/main/tools/geofilter.example.toml)は使用する版に合わせて参照してください。

## 最初は監査モードで確認する

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Easy Setup で直接公開か CDN 経由かを選び、対象サービスと許可する国を指定します。監査モードを選ぶと、通信を維持したまま遮断予定件数を確認できます。想定どおりであれば `sudo geofilter --apply` で遮断を有効にします。管理用 SSH を対象にする場合は、現在の接続を保ったまま、別セッションで新規ログインを確認します。

直接公開する Web サーバーでは、対応する AI・検索クローラーの公式 IP を国別判定の前に通せます。CDN 経由の通信ではサーバーから見える接続元が CDN になるため、閲覧者の国別制限は CDN 側で設定します。ルールの順番や対象ポートは [設定例](tools/geofilter.example.toml)、コマンドは[日本語マニュアル](packaging/geofilter.ja.8)で確認できます。

## 世界各地からの TCP 接続確認（Globalping、main の v0.10.0）

この機能はソース版に含まれます。上記の配布パッケージ v0.8.1-2 には含まれません。

自分が管理し、測定と公開の権限がある宛先だけに使います。**測定条件と結果は公開されます。** CDN の背後にあるオリジンサーバーの IP を指定すると、その IP も公開されます。国外での保存や第三者による無期限の複製があり得ます。Ctrl+C で中断しても、送信済みの依頼や公開は撤回できません。[Globalping 利用規約](https://globalping.io/terms)・[データの取扱い](https://globalping.io/terms/privacy-policy)

1. 端末で `geofilter --globalping` を実行します。一般ユーザーでも利用できます。案内を読み、公開 IPv4・IPv6 アドレスを1つ、またはホスト名を入力し、TCP ポート（1〜65535、既定443）を指定します。
2. **測定の確認前に通信が発生します。** ホスト名は端末の DNS で解決し、候補が複数なら1つ選びます。Globalping に送る宛先は選んだ公開 IP だけです。観測地点一覧と無料枠の照会で、Globalping 側に端末の接続元 IP が伝わります。
3. オンラインの観測地点がある国・地域ごとに最大1地点を選び、日本（JP）があれば先頭にします。各地点から TCP ping を1回行い、最大50地点ずつに分けて依頼します。未認証の無料枠は接続元 IP ごとに毎時250テストです。全地点分の残枠がなければ測定を依頼しません。
4. 宛先と測定範囲を確認し、`[y/N]` で `y` または `yes`（大文字・小文字を区別しません）を入力すると、全地点分を一括で承認します。空欄で中止します。

結果には測定 ID が表示されます。`geofilter --globalping --detail` では測定元の AS 番号も表示します。確認範囲は TCP 接続までで、TLS・HTTP は対象外です。接続不成立でも、接続拒否と応答なしを区別できず、GeoFilter による遮断は確定できません。

root で実行し、対象 TCP ポート専用のカウンターを前後で比較できる場合のみ、受信・遮断パケットの増分を参考表示します。全送信元・両 IP 版の合計で、個別の測定との対応は不明です。監査中は遮断予定数を示します。

## 適用前に通信を確認する

v0.8.1 のパッケージには `--simulate` が含まれます。送信元を実際の管理元 IP に置き換えて実行してください。

```sh
sudo geofilter --simulate --from=192.0.2.10 --port=22
sudo geofilter --simulate --from=asn:10010 --protocol=udp --port=443
geofilter --simulate --help
```

適用中の設定と変更案で、最初に一致するルールを比較できます。別の変更案は `--config=/path/to/config.toml` で指定します。照会中に接続やデータ取得、設定変更は行いません。ASN の照会には検証済みのローカルデータが必要です。「判定不能」の場合は通過を確認できていません。

## v0.8.1 の IP リスト検査と通信履歴

- `geofilter --status --detail`: 取得結果と、保留した更新候補の追加・削除の範囲を表示します。CDN・AI・検索のリストは、全域を覆う候補を拒否し、適用済みの範囲から25%を超えて変わる候補を保留します。
- DB-IP Country Lite のオンライン取得は、対象月の展開済み CSV を公式 SHA-1 と照合します。日本（`JP` または `!JP`）を使うルールでは、適用済みデータから10%を超えて変わる候補を保留します。署名した更新だけを配布する運用も選べます。
- `sudo geofilter --traffic-history`: 直近7日の日別の受信・遮断・ルール一致数を表示し、`--days 30` で期間を変えます。約5分ごとに観測し、履歴は365日分で、送信元アドレスは保存しません。
- `geofilter --verify-googlebot IP`: 観測した IP が Google のクローラーかを、逆引きと正引きで確認します。
- `geofilter --simulate`: 保存しただけの変更案は「未適用」と表示します。未取得のデータは判定不能となり、`geofilter --apply --audit`（観察のみ）で取得するよう案内します。

### MCP Bridge（オプション）

AI アシスタントなどの MCP クライアントから、GeoFilter の設定や日別集計を参照し、承認付きで変更するための別プログラムです（MCP は、AI が外部のツールに接続するための規格です）。現在は開発版のみで、一般には提供しておらず、このリポジトリにも含まれません。GeoFilter 本体の機能は、Bridge がなくてもすべて使えます。

ソースにある `--bridge-` で始まる引数は Bridge 用で、通常は使いません。

## ソースから確認する

Linux と Python 3.11 以上で実行できます。テストには Git も使用します。

- バージョンの確認は `python3 tools/geoip-web.py --version`
- テストの実行は `python3 -m unittest discover -s tests`

<details>
<summary>配布パッケージをソースからビルドする</summary>

リポジトリのルートで、Ubuntu は `sh packaging/build.sh deb`、AlmaLinux は `sh packaging/build.sh rpm` を実行します。ビルドには Ubuntu で `dpkg-deb`、AlmaLinux で `rpm-build`、`systemd-rpm-macros`、`/usr/bin/python3.12` が必要です。生成先は `.tmp/packages/` です。

</details>

## ライセンスと国別データ

GeoFilter は [GNU GPL バージョン3のみ](LICENSE)（`GPL-3.0-only`）です。オフラインテストで使用する[国別データ2点](benchmarks/2026-11-28/inputs)は DB-IP が提供する2026年10月版・11月版の IP to Country Lite です。配布元のまま収録しています。[IP Geolocation by DB-IP](https://db-ip.com/) · [データの配布元](https://db-ip.com/db/download/ip-to-country-lite) · [データのライセンス CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
