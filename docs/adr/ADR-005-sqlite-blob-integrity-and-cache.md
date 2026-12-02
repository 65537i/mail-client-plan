# ADR-005: SQLite・blob整合性、migration、backupと平文cache

- 状態: 初版の保存方針を採用。SQLite adapterとAC-02/20の実装・検証は未完了
- 決定日: 2026-11-27

## 背景

SQLiteのWALと外部blobを組み合わせるため、process crash、migration失敗、disk full、backup/restoreでDB参照と実ファイルが食い違わない契約を決める。本文・添付を保存する初版の暗号化範囲も明示する。

現在の[設計書](../01-design.md)は、RustだけがSQLとファイルへアクセスし、本文・DB・FTS・添付を初版では平文cacheにする前提である。`rusqlite` 0.38.0はbundled SQLiteを使う検索PoCにだけ含まれ、製品用repository、migration、blob、backup実装は存在しない。

## 決定

### DBとmigration

- SQLiteをローカル永続storeとし、接続はRust adapterだけが所有する。Vue、IPC payload、browser storageからSQL・DB path・任意filesystem pathへアクセスさせない。
- 初期のproduction adapter候補は既存PoCと同じ`rusqlite` + bundled SQLiteとし、Phase 01で対象OSのbuild、FTS5、transaction、障害時挙動を検証する。別driverとの併用はしない。検証に失敗した場合はproduction採用前にADRを更新する。
- DBはWAL、`busy_timeout`、初期`synchronous=FULL`を使い、アプリprofileは単一instance lockで保護する。SQLite runtime / filesystemが保証しない耐久性をこの設定だけで主張しない。
- schema migrationはversion・checksum付きのforward-only migrationとする。migration開始時に元DBを保持し、失敗・kill時に元のDBを削除・上書きしない。migration履歴とschema変更は同一transactionで確定できる設計とし、transaction外の変更が必要なら、staging DBと検証後の置換方式を別途実証する。
- backupはSQLiteの一貫性を保つbackup API等で取得し、稼働中の`.db`単体コピーやWALファイルの独立コピーをbackupとみなさない。復元は元profileを退避し、DB integrity・migration version・blob参照を検証してから有効化する。失敗時に元データへ戻せることを要求する。

### blobの整合性

- DBはblob参照の正本とする。保存名はRustが生成した不透明なIDとし、メール由来のfilename、CID、Message-IDをfilesystem pathへ連結しない。各I/Oで解決後のpathがアプリ専用root内にあることを検証し、symlink / reparse pointによるroot外参照を拒否する。
- 新しいblobはアプリ専用領域内の一時ファイルへ書き、サイズ/hashを検証し、file sync後にatomic renameしてから、同じoperationのDB transactionで参照とmetadataを確定する。DB参照commit前に最終blobを消さない。
- operation失敗・crashで残る一時/未参照blobは起動時reconciliationで検出する。profile lock取得後にDB参照を照合し、現行参照を消さず、一時ファイルや孤立blobの削除は安全性を確認できたものだけに限定する。
- 削除はDB参照・FTS行をtransactionで先に除去し、commit後にblobを回収する。commit前の物理削除は禁止する。`ref_count`は参照行とtransactionで整合させ、reconciliationで検査できる補助値とする。
- backupはDBだけで完了とせず、blobとmanifest/checksumを同じ論理snapshotとして取得する。DBとblobの間のcrash-consistent backup / restore方式はPhase 01/08の実験で確定するまでは未実装扱いとする。

### cacheの機密性

- 初版は本文、件名等のmetadata、FTS index、添付をアプリ専用profileに平文で保存する。これは保存メールの機密性をOS SecretStoreが保護するという意味ではない。
- profileにはOS標準の最小filesystem permissionを適用し、利用者にはFileVault / BitLocker等のdevice encryptionを推奨する。SecretStoreには資格情報だけを保存し、本文cacheの暗号化・鍵導出・復旧を代替させない。
- 初版ではSQLCipherのみ、blobのみ等の部分暗号化を行わない。製品要件がapplication-level at-rest encryptionへ変わる場合は、DB・WAL・FTS・blob・backupすべての暗号化範囲、鍵保管/復旧、migration、全OS配布条件を別ADRで定義し、既存平文cacheからの安全な移行を出荷前gateにする。

## 検証と未達

- 検索PoCで`rusqlite` 0.38.0 / bundled SQLite / FTS5を使うfixture試験はあるが、production storeの選定承認、schema migration、WAL、backup API、blob I/Oは未実装。
- AC-02では空DB初期化、migration中断、失敗時の元DB保持、integrity checkを検証する。AC-20ではdisk full・readonly・DB破損・backup restoreを注入し、draft/outboxを失わないことまで確認する。blob導入時はwrite/fsync/rename/DB commitの各境界でkillし、参照整合性・孤立ファイル回収・backup/restoreを別途試験する。
- Windows / Linux / macOSのfilesystem、atomic replace、permissions、disk-full挙動は同等と仮定しない。対象OSごとの実行証跡を取得するまでAC-02/20を合格にしない。

## 結果と再評価条件

この決定により、初版ではmail cacheが平文であることを設計上明示する。DBやblob実装を先行して成功扱いにせず、Phase 01でRust境界とmigrationを実装し、AC-02/20の障害試験で保証範囲を確認する。

保存時暗号化が製品要件となる、選択したSQLite adapterが6対象OSのbuild/transaction/FTS要件を満たさない、またはbackup/restoreで未送信データ・blob参照を保持できない場合は、本ADRを再評価し該当gateを閉じるまで製品接続を止める。

## 根拠

- [設計書: 保存モデル](../01-design.md)
- [受け入れ基準: AC-02 / AC-20](../02-acceptance-tests.md)
- [SQLite Online Backup API](https://www.sqlite.org/backup.html)
- [SQLite Write-Ahead Logging](https://www.sqlite.org/wal.html)
