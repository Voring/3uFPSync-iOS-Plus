# VPN 不要の直結ペアリング実装メモ

この文書は、3uFPSync-iOS で「classic lockdown のペアリングファイルを取り込むだけでインストールできる」経路（以下、直結）の実装を記録したものです。上流 [soci-art/3uFPSync-iOS](https://github.com/soci-art/3uFPSync-iOS) の実装を本フォークの 3 経路（aid / 3uTools / i4）構成に移植した内容です。

## 目的

- **classic lockdown** を含むペアリングファイルを取り込んだとき、内蔵ループバックも LocalDevVPN も使わずにインストールできるようにする。
- **composite**（lockdown と RPPairing の両方を含む）ファイルにも対応する。
- 直結に失敗し、かつファイルに RPPairing が含まれている場合は、従来の `tunnel_create_rppairing` + ループバック経路に自動でフォールバックする。
- 既存のループバック経路は削除せず、優先順位を一つ増やすだけにとどめる。

## 関係するファイル

| ファイル | 役割 |
|---|---|
| `Shared/PairingRecord.swift` | `rppairing` / `lockdown` / `composite` の 3 種類を見分ける。`hasLockdown` と `hasRPPairing` を追加。 |
| `FPSync/DirectLockdownTransport.swift` | `en*` / `bridge*` のローカル IPv4 を列挙し、ldprobe 方式の直結ソケットを開く。 |
| `FPSync/DirectTunnel.swift` | classic lockdown 記録で lockdown セッションを張り、heartbeat と CoreDeviceProxy を起動して RSD adapter と handshake を得る。 |
| `FPSync/InstallEngine+Flow.swift` | インストールフローの先頭で直結を試し、失敗時は既存のループバック経路へ。 |
| `FPSync/InstallViewModel.swift` | 直結の状態（未配対 / Wi-Fi 待ち / 就緒）と案内文。従来の「lockdown は読み取り専用」警告を撤去。 |
| `FPSync/ContentView.swift` | 「免 VPN」チップと案内文。 |
| `Shared/L10nDirect.swift` | 直結まわりの文言（`LD()`）。 |
| `Tests/ProtocolTests/main.swift` | composite の判定と `hasLockdown` / `hasRPPairing` のテスト。 |

## 直結ソケットの原理

[zhosix/ldprobe](https://github.com/zhosix/ldprobe)（AGPL-3.0）が公開している手法の独立実装で、ldprobe のソースは流用していません。

1. 本機の IPv4 インターフェースを列挙し、`en*`（Wi-Fi）と `bridge*`（個人ホットスポット）だけを残す。loopback、point-to-point、`pdp*`（セルラー）、`utun*` / `ipsec*`、`169.254.*` は除外する。
2. `socket(AF_INET6, SOCK_STREAM, 0)` を開く。
3. `IPV6_V6ONLY = 0` にし、宛先は IPv4-mapped の `::ffff:<インターフェースの IPv4>` にする。
4. `IPV6_BOUND_IF = lo0` で束縛し、サンドボックスがローカル 62078 番へ配送できるようにする。
5. 宛先ポート 62078 に `connect` し、`POLLOUT` を待って `SO_ERROR` を確認する。成功したらブロッキングモードに戻して idevice FFI に渡す。

そのため **Wi-Fi か、有効な個人ホットスポット（`bridge100`）** が必要です。セルラーだけの `pdp_ip0` は point-to-point なので条件を満たしません。

## RSD トンネルの構築

`DirectTunnel.open` の流れは次のとおりです。

1. 取り込んだペアリングファイルから classic lockdown の項目だけを取り出す（`HostID`、`SystemBUID`、`HostCertificate`、`HostPrivateKey`、`RootCertificate`、`RootPrivateKey`、`DeviceCertificate`、`EscrowBag`、`WiFiMACAddress`、`UDID`）。
2. `idevice_pairing_file_from_bytes` で classic 記録を解析する。
3. 候補インターフェースごとに、
   - `DirectLockdownTransport.openSocket` で 62078 番に接続し、
   - `idevice_from_fd` → `lockdownd_new` → `lockdownd_start_session` を classic 記録で実行する。
4. `lockdownd_start_service` で次のサービスを起動し、サービスごとに同じインターフェース・同じ IP で直結ソケットを開き直す。
   - `com.apple.mobile.heartbeat`
   - `com.apple.internal.devicecompute.CoreDeviceProxy`
5. heartbeat は `DirectHeartbeat` スレッドで Marco/Polo に応答し続ける。応答しないと iOS は CoreDeviceProxy のトンネルを閉じる（または hang up する）。
6. CoreDeviceProxy の流れは `core_device_proxy_new` → `core_device_proxy_get_server_rsd_port` → `core_device_proxy_create_tcp_adapter` → `adapter_connect` → `rsd_handshake_new`。
7. 得られた `adapter` / `handshake` / `heartbeat` を返し、以降の AFC、ATC、installation_proxy の処理は既存コードをそのまま使う。

## インストールフローでの扱い

`InstallEngine.flowRun` は次の順で経路を決めます。

1. `pairingKind.hasLockdown` が真なら直結を試す（ログは「ペアリング方式=直接（VPN なし）」）。
2. 直結が失敗し `hasRPPairing` が偽なら、その場でエラーにする（回り道をしても成功しないため）。
3. 直結が失敗し `hasRPPairing` が真なら、従来どおり `tunnel_create_rppairing` とループバック経路に回る（ログは「直接接続に失敗。リモートペアリング / 内蔵ループバックにフォールバックします」）。
4. トンネル確立後は、aid / 3uTools / i4 の認証と SINF 再個性化の処理にそのまま進む。直結は経路の選択だけを変え、認証まわりには手を触れていない。
5. `defer` で heartbeat を止め、`rsd_handshake_free` と `adapter_free` を呼ぶ。

## 制限

- Wi-Fi か個人ホットスポットが必須。セルラーだけでは使えない。
- 上流 ldprobe の対象は iOS 26.4 以降（上流は 26.4.2 / 27.0 / 27.0.1、27.2 の iPhone15,3 で実測）。本フォークでは実機検証していないため、失敗したらループバック経路を使ってください。
- lockdown のみのファイルは、直結に失敗するとフォールバック先がない。

## lockdown サービスの直結（iOS 16 対応）

`com.apple.internal.devicecompute.CoreDeviceProxy` は iOS 17 以降にしかありません。iOS 16 系でも実機インストールできるように、classic 記録の経路は **RSD を通さない** ように切り替えました（`FPSync/LockdownTransport.swift`）。

1. `DirectLockdownTransport.openSocket` で本機 62078 に接続し、`idevice_from_fd` → `lockdownd_new` → `lockdownd_start_session`（classic 記録）まで進む。
2. 以降は必要なサービスをその都度 `lockdownd_start_service` で起動し、返ってきたポートへ同じソケット（lo0 バインド + `::ffff:<en*/bridge* IPv4>`）で接続する。
   - `com.apple.afc`：`afc_client_new` で AFC クライアントを作り、`/PublicStaging` への書き込みと `/AirFair/sync/*` の読み書きに使う。
   - `com.apple.atc`：`AtcConnection` に渡して step2 → ATC `RequestingSync` / `ReadyForSync` → step3 をそのまま流す（RSDCheckin は不要）。
   - `com.apple.mobile.installation_proxy`：`Lookup` / `Install` / `Upgrade` を 4 バイト big-endian 長 + plist の framing で直接送る。
3. 端末が TLS を要求したサービスは `idevice_start_session`（classic 記録）で TLS を張ってから使う。ATC と installation_proxy は平文ポートのことが多く、その場合は素の socket 経路（`AtcConnection(socket:)`）を使う。
4. RSD 経路（`DirectTunnel`）は iOS 17.4 以降のフォールバックとして残してあり、classic セッションが拒否されたときだけ試す。

この構成では heartbeat は不要（lockdown セッションは 62078 の socket が開いている間だけ有効）。iOS 16.4.1 実機では「62078 接続 → セッション → 各サービス起動」まで通ることを確認済み。
