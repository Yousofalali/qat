# QAT Shield — AIエージェント実行時キルスイッチと検証可能な SHA-256 レシートチェーン

**言語:** [言語一覧](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md) · [Português](README.pt-BR.md)

**エージェントが実行する。QAT が判定とレシートを残す。**

**QAT Shield** は **QAT**（قَطّ）の公開名称です。AI エージェントのツール呼び出しを実行前に止め、各判定を **SHA-256** でオフライン再計算できるレシートチェーンに残します。正規サイト: [https://qat.steadywrk.app](https://qat.steadywrk.app)。ソース: [Yousofalali/qat](https://github.com/Yousofalali/qat)。メンテナ: **Yousof Al-Ali Al-Malkawi**（يوسف العلي الملكاوي）、**STEADYWRK** / SteadyWrk。

本稿は、エンタープライズの **AI ガバナンス** と **MCP セキュリティ** を担当する実装・監査側の読者を想定しています。必要なのは、プロンプト上の注意書きではなく、実行境界での拒否と、第三者が再検証できる証跡です。

## ガバナンス上の問い

エージェントがツールを呼んだあと、運用側に残るのはしばしば自己申告のログです。監査で問われるのは次の三点です。

1. その呼び出しは、実行前に許可されていたか。
2. 許可または拒否の判定を、後から独立に確認できるか。
3. 証跡は運用者の管理下に残り、外部サービスなしで検証できるか。

QAT Shield は、この三点に対してファイルと検証器で答えます。管理策への対応付けは証跡の説明であり、認証ではありません。

## 実行時の動き

- **デフォルト拒否。** 有効なスコープがなければ実行しません。Ed25519 の能力トークンが操作・対象・TTL を拘束し、呼び出し前に失効できます。
- **stdio MCP の門。** `qat proxy` が `tools/call` を判定します。拒否された呼び出しは JSON-RPC エラーとなり、子サーバーには届きません。
- **既存クライアントへの適用。** `qat wrap` は検出した stdio MCP の起動を `qat proxy` 経由に書き換えます。`--undo` で戻せます。
- **引数はダイジェストのみ。** 生の引数はレシートに残しません。
- **台帳と証明。** リポジトリの台帳は正規化プリイメージの **BLAKE3** と **SHA-256** を持ち、Ed25519 で署名します。`qat proof verify` は Sijill `.qat-proof` をオフライン検証します。公開サイトのセッションレシートは SHA-256 ハッシュチェーンです。ファイル全体の書き換え検知には、チェーン先頭の固定、または署名付き証明の書き出しが必要です。

正規サイトは、ツール実行前フックの経路を示します。終了コード `0` が許可、`2` が拒否です。本リポジトリの現行ツリーは、スコープ、プロキシ、台帳、証明検証のオープンコアです。コマンドの正は [COMMANDS.md](../COMMANDS.md) です。現行ツリーに `qat kill` はありません。

## 導入

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

続けて読む文書: [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CONTROL MAPPING](../CONTROL_MAPPING.md) · [CLAIMS](../CLAIMS.md)。

製品面とデモ: [https://qat.steadywrk.app](https://qat.steadywrk.app)。

## 限界

- フックやプロキシを迂回するツールは対象外です。強い隔離には VM またはコンテナが必要です。
- ポリシーは引数の形を見ます。コマンドの意図は解釈しません。
- 公開鍵を固定しない検証は、証明に埋め込まれた鍵のもとでの自己整合に留まります。監査提出時は `--public-key` を使います。
- 本番運用適合、認証取得、市場順位は主張しません。測定済みの範囲は [CLAIMS.md](../CLAIMS.md) を見てください。
- Linux / Ring-0 実行時は、公開済みの主張集合では未検証です。

## ライセンス

独自コードは Apache-2.0 です。eBPF の例外は [NOTICE](../../NOTICE) を参照してください。

メンテナ: **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
