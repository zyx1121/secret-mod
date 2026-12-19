<div align="center">

<h1>secret-mod</h1>

<p><strong>Claude Code 用得到、看不到的账号密码：prompt 上方的表单、macOS keychain、遮罩后的输出。</strong></p>

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

</div>

Claude 需要密码或 token 时，用 tool 向你要。你在 prompt 上方的表单填值，值存进 login keychain，Claude 只拿到名称。

## 功能

- **prompt 上方的表单**：retro 双线对话框，标题是用途描述，每栏一行，按钮是 `< Save >` `< Cancel >`，按 Enter 跳下一栏。
- **存进 keychain**：每个 secret 是一条 `kilo/<name>` generic password，值经 stdin 送给 `security`，不经 argv。
- **不含值的索引**：`list` 从 keychain 读名称、账号与注释。
- **用而不看**：`run` 把 secret 设成环境变量再执行命令，输出里的值全部遮掉。
- **按形状遮罩**：没存成 `kilo/` 的 token 也会遮，只要形状认得出来：20 字符以上的 `Bearer` 值、`sk_<hex>`、`sk-ant-`、`sk-`、GitHub 的 `ghp_` 等前缀、`github_pat_`、`glpat-`。
- **改与删**：同名再调用 `ask` 就是更新，账号保留；`delete` 在 macOS 会先问你。

## 安装

```sh
export CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1
```

```
/plugin marketplace add zyx1121/secret-mod
/plugin install secret-mod@secret-mod
```

## 限制

- 链上较后面的其他 PostToolUse hook 可能在遮罩之后改写结果。
- 非机密字段（host、url、user 等）只在 `run` 内遮罩，其他 tool 结果不遮。`user:token` 组合的 base64 会遮掉。
- 遮罩只挡值本身，挡不住由值算出的东西，例如哈希或长度。
- Bash 读 keychain 值的命令会被拦下；其他 tool 结果里的 `kilo/` 值（原文、base64、URL 编码、hex）都会遮掉。
- `run` 以外，短于 8 字符的值不遮，避免常见字被误遮。
- 在别处(另一台机器、另一个 session)存入的值，会在 keychain 或加密文件变更后的下一个工具结果开始遮掉。若改写后文件大小与修改时间都没变，最多 15 秒内才会遮掉。
- 你自己贴进对话的值不会遮。
- 读不到 keychain 时（上锁或经 ssh），tool 结果会先扣住，直到读得到。
- 表单输入是明文显示。
- keychain 需要 macOS。其他系统的密钥放在 sops 加密文件，通过 PATH 上的 `kilo-secrets` 存取：`list`、`run` 与遮罩读它(`meta`、`dump`、`get`)。那里没有表单：`ask` 会说明怎么用 `kilo-secrets set` 存值，`delete` 在 `confirm` 再填一次名称时运行 `kilo-secrets remove`(那里没有对话框能问你)。加密文件留下删除记号，Mac 下次 `restore` 会删掉 keychain 副本，旧值仍留在加密文件的历史里。
- Bash 与 `run` 都可以运行 `kilo-secrets set` 与 `sync`：两者不输出值，所以命令自己产生的值(例如 API 返回的 token)可以用管道送进 `set`，不会进入对话。前面不能有赋值或包装命令(`GIT_…=… kilo-secrets sync`、`env … kilo-secrets set`)，这类写法会被拦，因为 git 与 sops 会从环境变量拿命令与密钥。

## 许可

[MIT](LICENSE)
