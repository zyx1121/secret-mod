<div align="center">

<h1>secret-mod</h1>

<p><strong>Claude Code 用得到、看不到的帳密：prompt 上方的表單、macOS keychain、遮罩後的輸出。</strong></p>

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

</div>

Claude 需要密碼或 token 時，用 tool 向你要。你在 prompt 上方的表單填值，值存進 login keychain，Claude 只拿到名稱。

## 功能

- **prompt 上方的表單**：retro 雙線對話框，標題是用途描述，每欄一行，按鈕是 `< Save >` `< Cancel >`，按 Enter 跳下一欄。
- **存進 keychain**：每個 secret 是一筆 `kilo/<name>` generic password，值經 stdin 送給 `security`，不經 argv。
- **不含值的索引**：`list` 從 keychain 讀名稱、帳號與註解。
- **用而不看**：`run` 把 secret 設成環境變數再執行指令，輸出裡的值全部遮掉。
- **依形狀遮罩**：沒存成 `kilo/` 的 token 也會遮，只要形狀認得出來：20 字元以上的 `Bearer` 值、`sk_<hex>`、`sk-ant-`、`sk-`、GitHub 的 `ghp_` 等前綴、`github_pat_`、`glpat-`。
- **改與刪**：同名再呼叫 `ask` 就是更新，帳號保留；`delete` 在 macOS 會先問你。

## 安裝

function hooks 還在 early access，先在 shell profile 打開：

```sh
export CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1
```

再在 Claude Code 安裝：

```
/plugin marketplace add zyx1121/secret-mod
/plugin install secret-mod@secret-mod
```

## 使用

| Tool | 作用 |
|------|------|
| `ask` | 叫出 `kilo/<name>` 的表單，立刻回傳；存檔或取消時送訊息開下一輪 |
| `run` | 用 `zsh -c` 執行指令，secret 當環境變數，輸出遮罩 |
| `list` | 列出 `kilo/` 項目與對應的環境變數名 |
| `delete` | 刪除 `kilo/<name>`：macOS 上等你確認，其他系統要 `confirm` 再填一次名稱 |

表單要點一下或按 `ctrl+x tab` 才能打字。

## 限制

- 鏈上較後面的其他 PostToolUse hook 可能在遮罩之後改寫結果。
- 非機密欄位（host、url、user 等）只在 `run` 內遮罩，其他 tool 結果不遮。`user:token` 組合的 base64 會遮掉。
- 遮罩只擋值本身，擋不住由值算出的東西，例如雜湊或長度。
- Bash 讀 keychain 值的指令會被擋下；其他 tool 結果裡的 `kilo/` 值（原文、base64、URL 編碼、hex）都會遮掉。
- `run` 以外，短於 8 字元的值不遮，避免常見字被誤遮。
- 在別處(另一台機器、另一個 session)存入的值，會在 keychain 或加密檔變更後的下一個工具結果開始遮掉。若改寫後檔案大小與修改時間都沒變，最多 15 秒內才會遮掉。
- 你自己貼進對話的值不會遮。
- 讀不到 keychain 時（上鎖或經 ssh），tool 結果會先扣住，直到讀得到。
- 表單輸入是明碼顯示。
- 鑰匙圈需要 macOS。其他系統的密鑰放在 sops 加密檔，透過 PATH 上的 `kilo-secrets` 存取：`list`、`run` 與遮蔽讀它(`meta`、`dump`、`get`)。那裡沒有表單：`ask` 會說明怎麼用 `kilo-secrets set` 存值，`delete` 在 `confirm` 再填一次名稱時跑 `kilo-secrets remove`(那裡沒有對話框能問你)。加密檔留下刪除記號，Mac 下次 `restore` 會刪掉鑰匙圈副本，舊值仍留在加密檔的歷史裡。
- Bash 與 `run` 都可以跑 `kilo-secrets set` 與 `sync`：兩者不印出值，所以指令自己產生的值(例如 API 回傳的 token)可以用管線送進 `set`，不會進對話。前面不能有賦值或包裝指令(`GIT_…=… kilo-secrets sync`、`env … kilo-secrets set`)，這類寫法會被擋，因為 git 與 sops 會從環境變數拿指令與金鑰。

## 授權

[MIT](LICENSE)
