# ADR-008: SMTP不明状態、Sent保存と再試行

- 状態: 送信状態契約を採用。production SMTP / Outbox adapterとprovider別保存方式は未実装
- 決定日: 2026-11-27

## 背景

SMTPはDATA終端を受け取ったserverの受理と、最終応答の受信・ローカル永続化を単一transactionにできない。Sent folderへの保存も別のIMAP operationであり、SMTPを再送して解決してはならない。AC-12/13/14/15に先立ち、受理・不明・送信済み保存を区別する。

現在の[設計書](../01-design.md)は永続Outbox、immutable MIME snapshot、`unknown`、Sent APPENDの独立状態を定義する。固定`lettre` 0.11.23は任意の`smtp-poc` feature下の候補で、production UI、Outbox、SMTP adapterへは接続されていない。

## 決定

### SMTP attemptと結果

- SMTP認証は検証済みimplicit TLSまたは必須STARTTLSの完了後にだけ行う。STARTTLS拒否、証明書不可信、hostname mismatchで認証情報を送らず、平文fallbackしない。
- 各送信はユーザーが確認したdraft revision・宛先envelope・MIME bytesを固定したOutbox jobとして記録する。同じ`operationId`の重複操作は新規配送を開始せず、同じjobを参照する。Message-IDはSMTP exactly-once保証として扱わない。
- `accepted`はDATA完了後の完全なpositive final responseを受信・検証した時点でのみ記録する。final responseがnegativeならrejectとして記録し、成功表示しない。
- DATA送出の終端以降、またはSMTP受理とlocal `accepted`永続化の境界で結果が不明になった場合は`unknown`へ移す。unknownは「配送された可能性あり」と表示し、SMTPを自動再送しない。SMTP library errorの種類だけから再送安全性を推測しない。
- 接続・TLS・認証・envelope等、DATA送信前に未送信と証明できる失敗だけをretry candidateとする。具体的なretry policyはprovider rate limit・transient classificationと併せPhase 05で定義する。認証失敗や恒久拒否を自動連打しない。
- unknownからの再送は、利用者に重複配送の可能性を表示し、明示確認を得た別attemptとしてのみ許可する。新しいattemptも履歴に残す。

### 宛先と送信内容

- RCPTごとの受理・拒否結果を保存する。初版は一宛先でも拒否があればDATAを送らず、RSETしてjob全体を失敗扱いとする。部分配送を成功形に隠さない。
- BccはSMTP envelopeにのみ含め、MIME headersおよびSentコピーへ出さない。To/Cc/Bccの重複やヘッダ改行は送信前に検証する。
- draft変更後もqueued MIME bytesは変化させない。変更内容を送る場合は新revisionの確認・別jobを必要とする。

### Sent copy

- SMTP `accepted`とSent保存は独立した状態とする。accepted後は`sent_copy_pending`へ進め、IMAP APPEND成功を確認して初めて保存完了にする。
- Sent APPEND失敗・応答不明でもSMTP送信を再実行しない。APPEND結果が曖昧ならfolderを再照合し、Message-IDだけで一意性を仮定せず、重複可能性を扱う。
- providerが送信済みメールを自動保存するか、どのfolderをSentとするかはprovider profileで明示する。自動保存される構成では二重APPENDを避ける。未調査のproviderへ推測した保存方式を適用しない。
- `sent_copy_pending` / `unknown` / queuedは自動eviction対象にせず、再起動後も状態・MIME snapshot・利用者に必要な案内を保持する。

## 候補と検証証拠

- `lettre` 0.11.23のTokio / rustls SMTP transportを候補とし、任意PoC featureに限定する。final 250 / 550、RCPT拒否でDATA未送出、implicit TLS / 必須STARTTLS、TLS失敗時の認証0回を合成sinkで検証している。
- 合成sinkがDATA終端後に切断、またはCRLF未完の250を返すfixtureで、送信候補は成功ともSMTP rejectとも判定できないerrorを返す。単一sendと切断後250msの観測で、自動再接続がないことをLinux ARM64で確認している。
- これらは候補libraryと1回のsend callの検証であり、永続Outbox、process kill後のunknown復旧、長期retry抑止、部分宛先UX、Sent APPENDと重複解消を証明しない。Windows / macOS runtime、実provider、実資格情報は未検証である。

## 結果と再評価条件

この契約ではSMTP受理をメールが必ず受信者へ配達された証明とはみなさず、final positive responseまで成功表示しない。不明区間は利用者に開示し、自動重複送信を避ける。送信済みcopyの失敗を配送retryに結び付けない。

候補libraryがfinal statusを欠落させる、TLS前に認証を試みる、DATA後のerrorを明確に分類できない、またはOutboxがunknown・immutable MIME・Sent copyの独立状態を保持できない場合は、本ADRのcontractを満たさないためproduction採用を保留する。provider自動保存の挙動は実資格情報なしの公式仕様確認と合成試験を先行し、実provider試験は専用accountの明示承認後に限る。

## 根拠

- [設計書: SMTPと送信トレイ](../01-design.md)
- [受け入れ基準: AC-12〜15](../02-acceptance-tests.md)
- [ADR-002: SMTP候補](./ADR-002-imap-candidate-poc.md)
