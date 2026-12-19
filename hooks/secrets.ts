// Pure helpers: env var names, masking, keychain encoding.

export const PREFIX = 'kilo/'
export const FIELD = /^[a-z][a-z0-9_]{0,31}$/

export const envPrefix = (name: string) => name.toUpperCase().replace(/-/g, '_')
export const metaKey = (name: string) => `meta:${name}`
export const toHex = (s: string) =>
  Array.from(new TextEncoder().encode(s), b => b.toString(16).padStart(2, '0')).join('')

// Single-field items keep the raw value; multi-field items keep a JSON object.
export function envFor(name: string, value: string, account: string): Record<string, string> {
  const p = envPrefix(name)
  const env: Record<string, string> = { [p]: value }
  if (account) env[`${p}_ACCOUNT`] = account
  try {
    const parsed = JSON.parse(value)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'string' && FIELD.test(k.toLowerCase())) env[`${p}_${k.toUpperCase()}`] = v
      }
    }
  } catch {}
  return env
}

// Credentials recognized by their shape, so a token that was never stored as a
// kilo/ item is still masked: a service env file read with a filter on variable
// names lets `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer sk_...` through.
// Each shape has a fixed prefix or the Bearer scheme, so ordinary output does not match.
export const SHAPES: [RegExp, string][] = [
  [/\b(Bearer(?:\s+|%20))[A-Za-z0-9._~+/=-]{20,}/g, '$1[token]'],
  [/\bsk_[0-9a-f]{40,}\b/g, '[token]'],
  [/\bsk-ant-[A-Za-z0-9_-]{20,}/g, '[token]'],
  [/\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g, '[token]'],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, '[token]'],
  [/\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, '[token]'],
  [/\bglpat-[A-Za-z0-9_-]{20,}/g, '[token]'],
]

export function maskShapes(out: string): string {
  let masked = out
  for (const [re, to] of SHAPES) masked = masked.replace(re, to)
  return masked
}

export function mask(out: string, secrets: { name: string; values: string[] }[]): string {
  let masked = out
  for (const s of secrets) {
    for (const v of [...s.values].sort((a, b) => b.length - a.length)) {
      if (v.length > 0) masked = masked.split(v).join(`[${PREFIX}${s.name}]`)
    }
  }
  return maskShapes(masked)
}


// `security` prints an attribute as "text", or as 0xHEX when it holds non-ASCII bytes.
export function keychainAttr(block: string, key: string): string {
  const m = block.match(new RegExp(`"${key}"<blob>=(?:0x([0-9A-Fa-f]+)|"([^"]*)")`))
  if (!m) return ''
  if (m[2] !== undefined) return m[2]
  const bytes = new Uint8Array((m[1] ?? '').match(/../g)!.map(h => parseInt(h, 16)))
  return new TextDecoder().decode(bytes)
}

export type Item = { name: string; account: string; comment: string; modified: string; fields?: string[] }

// Parses `security dump-keychain` output (attributes only) into the items of this mod.
export function parseItems(stdout: string): Item[] {
  const items: Item[] = []
  for (const block of stdout.split(/^keychain: /m)) {
    if (!/^class: "genp"/m.test(block)) continue
    const attr = (k: string) => keychainAttr(block, k)
    const service = attr('svce')
    if (!service.startsWith(PREFIX)) continue
    const modified = block.match(/"mdat"<timedate>=\S*\s+"([^"\\]*)/)?.[1] ?? ''
    items.push({ name: service.slice(PREFIX.length), account: attr('acct'), comment: attr('icmt'), modified })
  }
  return items.sort((a, b) => a.name.localeCompare(b.name))
}

// Parses `kilo-secrets meta` output: every item shares the time the file last
// changed, so one change re-reads them all.
// A reply that lacks the list is a broken reply, not an empty store: it throws.
export function parseMeta(stdout: string): Item[] {
  const data = JSON.parse(stdout) as { modified?: unknown; items?: unknown }
  if (!Array.isArray(data.items)) throw new Error('kilo-secrets meta: no items')
  const items: Item[] = []
  for (const it of data.items as { name?: unknown; account?: unknown; comment?: unknown; fields?: unknown }[]) {
    if (typeof it?.name !== 'string') throw new Error('kilo-secrets meta: an item has no name')
    if (!it.name.startsWith(PREFIX)) continue
    const fields = Array.isArray(it.fields) ? it.fields.filter((f): f is string => typeof f === 'string' && FIELD.test(f)) : undefined
    items.push({ name: it.name.slice(PREFIX.length), account: String(it.account ?? ''), comment: String(it.comment ?? ''), modified: String(data.modified ?? ''), ...(fields ? { fields } : {}) })
  }
  return items.sort((a, b) => a.name.localeCompare(b.name))
}

// Parses `kilo-secrets dump` output: every secret with its value, from one
// decryption. An item without a string value would go unmasked, and one
// without its account would lose the user:secret pair masks, so both throw.
export function parseDump(stdout: string): { name: string; account: string; value: string }[] {
  const data = JSON.parse(stdout) as { items?: unknown }
  if (!Array.isArray(data.items)) throw new Error('kilo-secrets dump: no items')
  const out: { name: string; account: string; value: string }[] = []
  for (const it of data.items as { name?: unknown; account?: unknown; value?: unknown }[]) {
    if (typeof it?.name !== 'string' || typeof it.value !== 'string' || typeof it.account !== 'string') throw new Error('kilo-secrets dump: an item has no name, account or value')
    if (it.name.startsWith(PREFIX)) out.push({ name: it.name.slice(PREFIX.length), account: it.account, value: it.value })
  }
  return out
}

// Encodings a command can print a value in: raw, base64 (with and without the
// newline `echo` adds), URL encoding and hex.
export function variants(v: string): string[] {
  const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/=+$/, '')
  const json = JSON.stringify(v).slice(1, -1)
  // Go's JSON encoder (sops, gh) also escapes &, < and >.
  const goJson = json.replace(/[&<>]/g, c => '\\u00' + c.charCodeAt(0).toString(16))
  const out = new Set([v, encodeURIComponent(v), toHex(v), toHex(v).toUpperCase(), json, goJson])
  for (const s of [v, v + '\n']) {
    const b = b64(s)
    out.add(b)
    out.add(b.replace(/\+/g, '-').replace(/\//g, '_'))
  }
  out.delete('')
  return [...out]
}

// Values shorter than this are left alone outside `run`: masking `admin` in
// every tool result would wreck ordinary output.
export const MIN_GLOBAL = 8

// Field names that hold no secret (a host, a region). `url` and `endpoint` are
// left out on purpose: a DSN, webhook or presigned link carries a credential.
// These fields are masked inside `run` output but kept out of the global set
// that covers other tools.
export const NON_SECRET_FIELDS = ['host', 'hostname', 'domain', 'port', 'region', 'user', 'username', 'email', 'account']

export const isNonSecretField = (field: string) => NON_SECRET_FIELDS.includes(field.toLowerCase())

// Values of one item that are masked in every tool result.
export function globalValues(name: string, value: string): string[] {
  const p = envPrefix(name)
  return Object.entries(envFor(name, value, ''))
    .filter(([k, v]) => v.length >= MIN_GLOBAL && !(k.startsWith(`${p}_`) && isNonSecretField(k.slice(p.length + 1))))
    .map(([, v]) => v)
}

// HTTP Basic style pairs `<account>:<secret>` and `<fieldA>:<fieldB>` (ordered,
// secret fields only) whose encodings a command may print. Only secrets of at
// least `minLen` chars take part. Hashes and lengths are not covered.
export function pairValues(name: string, value: string, account: string, minLen = 0): string[] {
  const p = envPrefix(name)
  const env = envFor(name, value, '')
  const secret = Object.entries(env).filter(([k, v]) => v.length >= minLen && !(k.startsWith(`${p}_`) && isNonSecretField(k.slice(p.length + 1))))
  const out = new Set<string>()
  if (account) for (const [, v] of secret) out.add(`${account}:${v}`)
  const fields = secret.filter(([k]) => k !== p)
  for (const [a, x] of fields) for (const [b, y] of fields) if (a !== b) out.add(`${x}:${y}`)
  return [...out]
}

// Masks every string inside a tool result; returns undefined when nothing matched.
export function maskDeep(value: unknown, secrets: { name: string; values: string[] }[]): unknown {
  let hit = false
  const walk = (x: unknown): unknown => {
    if (typeof x === 'string') {
      const m = mask(x, secrets)
      if (m !== x) hit = true
      return m
    }
    if (Array.isArray(x)) return x.map(walk)
    if (x && typeof x === 'object') return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, walk(v)]))
    return x
  }
  const out = walk(value)
  return hit ? out : undefined
}

// A shell command that prints a keychain value: `security find-*-password` with
// -w or -g, `dump-keychain -d`, `export`, or the interactive `security -i`.
// The command is split into words with shell quoting, so quoted text such as a
// commit message is one word and never a command.
type Cmd = string[]
// A heredoc body and the command it feeds; `quoted` when its tag is quoted
// (`<<'EOF'`), so the shell does not expand `$(…)` in it.
type Body = { cmd: Cmd; body: string; quoted: boolean }

// Where a comment that starts at `at` ends: the next newline, or inside
// backquotes the next backquote if it comes first (that only fails closed).
function commentEnd(src: string, at: number, inTick: boolean): number {
  const nl = src.indexOf('\n', at)
  const tick = inTick ? src.indexOf('`', at) : -1
  return tick >= 0 && (nl < 0 || tick < nl) ? tick : nl
}

// Whether a `#` at `at` may start a comment: only at the start of the text or
// after a blank, `;`, `&`, `|` or `(`. After a closing `)` or a backquote bash
// keeps it in the same word (`echo $(true)#; cmd` runs cmd), and keeping the
// text only fails closed.
function commentStart(src: string, at: number): boolean {
  return at === 0 || /[\s;&|(]/.test(src[at - 1]!)
}

function parse(src: string): { cmds: Cmd[]; subs: string[]; bodies: Body[] } {
  const cmds: Cmd[] = []
  const subs: string[] = []
  const bodies: Body[] = []
  let cmd: Cmd = []
  let word = ''
  let inWord = false
  const endWord = () => {
    if (inWord) cmd.push(word)
    word = ''
    inWord = false
  }
  const endCmd = () => {
    endWord()
    if (cmd.length) cmds.push(cmd)
    cmd = []
  }
  const heredocs: { tag: string; cmd: Cmd; quoted: boolean }[] = []
  // Open `${` and backquote spans: a `#` there is no comment to bash.
  let braces = 0
  let inTick = false
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!
    // A heredoc body is data, not commands: skip it up to its delimiter line.
    if (c === '<' && src[i + 1] === '<' && src[i + 2] !== '<') {
      const m = src.slice(i + 2).match(/^-?\s*(['"]?)([A-Za-z0-9_]+)\1/)
      if (m) {
        heredocs.push({ tag: m[2]!, cmd, quoted: m[1] !== '' })
        i += 1 + m[0].length
        continue
      }
    }
    if (c === '\n' && heredocs.length) {
      endCmd()
      let at = i + 1
      for (const { tag, cmd: owner, quoted } of heredocs.splice(0)) {
        const lines = src.slice(at).split('\n')
        const k = lines.findIndex(l => l.trim() === tag)
        bodies.push({ cmd: owner, body: (k < 0 ? lines : lines.slice(0, k)).join('\n'), quoted })
        at += k < 0 ? src.length : lines.slice(0, k + 1).join('\n').length + 1
      }
      i = Math.min(at, src.length) - 1
      continue
    }
    if (c === '$' && src[i + 1] === "'") continue
    if (c === '\\') {
      word += src[i + 1] ?? ''
      inWord = true
      i++
    } else if (c === "'") {
      const j = src.indexOf("'", i + 1)
      const end = j < 0 ? src.length : j
      word += src.slice(i + 1, end)
      inWord = true
      i = end
    } else if (c === '"') {
      let j = i + 1
      let raw = ''
      while (j < src.length && src[j] !== '"') {
        if (src[j] === '\\' && j + 1 < src.length) {
          raw += src[j + 1]
          j += 2
        } else raw += src[j++]
      }
      // Command substitutions run even inside double quotes.
      for (const m of raw.matchAll(/\$\(([^]*?)\)|`([^`]*)`/g)) subs.push(m[1] ?? m[2] ?? '')
      word += raw
      inWord = true
      i = j
    } else if (c === '$' && src[i + 1] === '(') {
      endCmd()
      i++
    } else if (c === '<' || c === '>') {
      // A redirect ends the word before it unless that word is a file
      // descriptor (`2>`), and stays one word with its target (`sh<f` is
      // `sh <f`, `./x.sh>log` is `./x.sh >log`, `2>&1` is one word).
      if (!/^\d+$/.test(word)) endWord()
      const op = src.slice(i).match(/^(<<<|<<|<>|<&|<|>>|>&|>\||>)/)![0]
      word += op
      inWord = true
      i += op.length - 1
    } else if (';&|\n()`'.includes(c)) {
      if (c === '`') inTick = !inTick
      endCmd()
    } else if (c === ' ' || c === '\t') {
      endWord()
    } else if (c === '#' && !inWord && braces === 0 && commentStart(src, i)) {
      // A `#` that starts a word starts a comment up to the end of the line,
      // as in a non-interactive shell (`#!/bin/bash`); `$#`, `${#x}` and
      // `a#b` stay words, and so does `$(true)#` (see commentStart). Inside
      // `${…}` it is no comment, and inside backquotes the comment ends at
      // the next backquote.
      const j = commentEnd(src, i, inTick)
      i = (j < 0 ? src.length : j) - 1
    } else {
      if (c === '{' && src[i - 1] === '$') braces++
      else if (c === '}' && braces > 0) braces--
      word += c
      inWord = true
    }
  }
  endCmd()
  return { cmds, subs, bodies }
}

// A redirect word as parse gives it, and one without its target.
const REDIRECT = /^\d*(<|>)/
const REDIRECT_OP = /^\d*(<<<|<<|<>|<&|<|>>|>&|>\||>)$/
const HERE_STRING = /^\d*<<<(.*)$/

// Programs that run another program: the one they run is what a rule judges.
const WRAPPERS = new Set(['env', 'sudo', 'command', 'exec', 'nohup', 'time', 'timeout', 'nice', 'xargs', 'builtin', 'doas'])
const KEY_PATH_SAFE = new Set(['ls', 'stat', 'test', '[', 'age-keygen'])
// Programs that search, describe or print: a tool name in their arguments is text.
const READERS = new Set(['grep', 'rg', 'git', 'gh', 'man', 'which', 'type', 'echo', 'printf', 'docker', 'podman'])

// Index of the program a command runs: after variable assignments, wrappers,
// their flags, and the one word that follows a flag (its argument) or is a number.
function program(words: Cmd): number {
  let wrapped = false
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) continue
    // A redirect may stand before the program (`<f sh`, `2>/dev/null bash f`).
    if (REDIRECT.test(w)) {
      if (REDIRECT_OP.test(w)) i++
      continue
    }
    if (WRAPPERS.has(base(w))) {
      wrapped = true
      continue
    }
    if (wrapped && (w.startsWith('-') || /^\d+(\.\d+)?[smhd]?$/.test(w))) continue
    // `sudo -u root sops`: `root` is the argument of -u, not the program.
    if (wrapped && i > 0 && /^-[a-zA-Z]$/.test(words[i - 1]!) && i + 1 < words.length && FILE_TOOLS.has(base(words[i + 1]!))) continue
    return i
  }
  return -1
}
const FILE_TOOLS = new Set(['kilo-secrets', 'sops', 'age', 'rage'])
const CONTAINERS = new Set(['docker', 'podman'])

// Options whose value git runs as a command.
const GIT_CMD_OPTS: Record<string, string[]> = {
  rebase: ['-x', '--exec'],
  difftool: ['-x', '--extcmd'],
  'filter-branch': ['--tree-filter', '--index-filter', '--msg-filter', '--env-filter', '--commit-filter', '--parent-filter', '--tag-name-filter'],
}
const GIT_ANY_OPTS = ['--upload-pack', '--receive-pack']
// Global options of git that take the next word as their value.
const GIT_GLOBAL_ARGS = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--config-env'])

// git is a reader, but it also runs commands it is handed: editors and pagers
// from the environment, `-c` values (an alias with `!`, core.pager), values
// written by `git config`, `rebase --exec`, `difftool --extcmd`, the filters of
// filter-branch, `bisect run` and `submodule foreach`. Each of these is
// returned so the caller judges it as a command. `data` holds config values
// (`-c`, `git config`, the environment), which are often URLs or remote text:
// they are judged as text, never against local files. `local` holds the
// commands a local shell runs (`bisect run`, and `submodule foreach` in each
// submodule's directory), whose script files are read too.
function gitRuns(words: Cmd, at: number): { scripts: string[]; data: string[]; tails: Cmd[]; local: { cmd: Cmd; moved: boolean }[]; deny: boolean } {
  const scripts: string[] = []
  const data: string[] = []
  const tails: Cmd[] = []
  const local: { cmd: Cmd; moved: boolean }[] = []
  const value = (v: string) => v.replace(/^!/, '')
  const env = new Map<string, string>()
  for (const w of words.slice(0, at)) {
    const m = w.match(/^([A-Za-z_][A-Za-z0-9_]*)=([^]*)$/)
    if (m) {
      env.set(m[1]!, m[2]!)
      data.push(value(m[2]!))
    }
  }
  // Aliases set on this line, by lower-case name: shell ones (`alias.x=!…`)
  // and those that name another git command (`alias.a=b`), which may be a
  // shell alias in turn.
  const aliases = new Map<string, string>()
  // The words in front of the subcommand (`-c …`), kept so an expanded alias
  // is judged with the same configuration.
  const globals: string[] = []
  const alias = (kv: string, val: string) => {
    const m = kv.match(/^alias\.([^=]+)=/i)
    if (m) aliases.set(m[1]!.toLowerCase(), val)
  }
  // `GIT_CONFIG_COUNT=n GIT_CONFIG_KEY_<i>=alias.x GIT_CONFIG_VALUE_<i>=…`
  // sets config the way `-c` does: git applies entries 0 to n-1 in numeric
  // order (a later one wins) and ignores the others. With no count on the
  // line (it may be exported earlier) every entry is registered, and two
  // entries for the same alias deny, since which one wins is unknown.
  let deny = false
  const keys = [...env.keys()]
    // git reads only decimal indexes with no leading zero (`_00` is ignored).
    .map(k => k.match(/^GIT_CONFIG_KEY_(0|[1-9][0-9]*)$/)?.[1])
    .filter((n): n is string => n !== undefined)
    .sort((a, b) => Number(a) - Number(b))
  const count = env.get('GIT_CONFIG_COUNT')
  // `GIT_CONFIG_PARAMETERS` sets config (aliases too) the way `-c` does. People
  // do not type it by hand, so a line that sets it is denied, not parsed.
  if (env.has('GIT_CONFIG_PARAMETERS')) deny = true
  const seen = new Set<string>()
  for (const n of keys) {
    if (count !== undefined && /^\d+$/.test(count) && Number(n) >= Number(count)) continue
    const key = env.get(`GIT_CONFIG_KEY_${n}`)!
    const name = key.match(/^alias\.(.+)$/i)?.[1]?.toLowerCase()
    if (name !== undefined && (count === undefined || !/^\d+$/.test(count))) {
      if (seen.has(name)) deny = true
      seen.add(name)
    }
    alias(`${key}=`, env.get(`GIT_CONFIG_VALUE_${n}`) ?? '')
  }
  let sub = ''
  let subAt = -1
  for (let i = at + 1; i < words.length; i++) {
    const w = words[i]!
    if (w === '-c' && i + 1 < words.length) {
      const kv = words[i + 1]!
      const val = kv.slice(kv.indexOf('=') + 1)
      data.push(value(val))
      alias(kv, val)
    }
    const ce = w === '--config-env' ? words[i + 1] : w.startsWith('--config-env=') ? w.slice('--config-env='.length) : undefined
    if (ce !== undefined) {
      // The value comes from a variable: one not set on this line is unknown.
      const name = ce.slice(ce.indexOf('=') + 1)
      if (!env.has(name)) deny = true
      alias(ce, env.get(name) ?? '')
    }
    if (GIT_GLOBAL_ARGS.has(w)) {
      globals.push(w, ...(i + 1 < words.length ? [words[i + 1]!] : []))
      i++
      continue
    }
    if (!w.startsWith('-')) {
      sub = w
      subAt = i
      break
    }
    globals.push(w)
  }
  if (subAt < 0) return { scripts, data, tails, local, deny }
  const rest = words.slice(subAt + 1)
  // git appends the words after a shell alias to its value and runs the result.
  const run = aliases.get(sub.toLowerCase())
  if (run?.startsWith('!')) scripts.push([run.slice(1), ...rest.map(w => `'${w.replace(/'/g, `'\\''`)}'`)].join(' '))
  // An alias that names a git command runs git again with its words in front:
  // that git line is judged as a command, so a chain of aliases (or a loop,
  // which stops at the depth limit and is denied) is followed to its end.
  // The assignments in front go along, so `GIT_CONFIG_*` aliases stay set.
  else if (run !== undefined) tails.push([...words.slice(0, at).filter(w => /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)), 'git', ...globals, ...parse(run).cmds.flat(), ...rest])
  // An own property only: `git constructor` must not reach Object.prototype.
  const opts = [...(Object.hasOwn(GIT_CMD_OPTS, sub) ? GIT_CMD_OPTS[sub]! : []), ...GIT_ANY_OPTS]
  // git accepts any unambiguous prefix of a long option (`--exe` for `--exec`),
  // so a prefix of at least 2 letters counts as the option. A wrong match only
  // denies, which is the safe side.
  const isOpt = (o: string) =>
    opts.includes(o) || (/^--[^-=][^=]+$/.test(o) && opts.some(x => x.startsWith('--') && x.startsWith(o)))
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!
    if (isOpt(w) && i + 1 < rest.length) scripts.push(rest[i + 1]!)
    const eq = w.indexOf('=')
    if (eq > 0 && isOpt(w.slice(0, eq))) scripts.push(w.slice(eq + 1))
    // A short option can sit in a cluster of flags (`-ix cmd`) and take its
    // value attached (`-x'sops -d f'`, `-ixcmd`). Whatever follows its letter
    // is the value, else the next word. A letter that is really the value of
    // an earlier option only denies, which is the safe side.
    if (/^-[^-]/.test(w) && !isOpt(w)) {
      for (const o of opts) {
        if (!/^-[a-zA-Z]$/.test(o)) continue
        const k = w.indexOf(o[1]!, 1)
        if (k < 0) continue
        if (k + 1 < w.length) scripts.push(w.slice(k + 1))
        else if (i + 1 < rest.length) scripts.push(rest[i + 1]!)
      }
    }
  }
  if (sub === 'config') for (const w of rest) if (!w.startsWith('-')) data.push(value(w))
  if (sub === 'bisect' && rest[0] === 'run') {
    tails.push(rest.slice(1))
    local.push({ cmd: rest.slice(1), moved: false })
  }
  if (sub === 'submodule') {
    const k = rest.indexOf('foreach')
    // Skip only foreach's own options; the command keeps its flags.
    let j = k + 1
    while (k >= 0 && ['--recursive', '--quiet', '-q', '--'].includes(rest[j]!)) j++
    if (k >= 0) {
      tails.push(rest.slice(j))
      local.push({ cmd: rest.slice(j), moved: true })
    }
  }
  return { scripts, data, tails, local, deny }
}

// Options of `docker run/exec/create` that take the next word as their value
// (unless written `--opt=value`); other options take none. An option missing
// here makes its value read as the image, so the real image reads as the
// program and every word after it is still scanned: nothing is lost.
const CONTAINER_ARGS = new Set([
  '--name', '--volume', '--env', '--env-file', '--publish', '--workdir', '--user', '--network', '--net',
  '--mount', '--entrypoint', '--hostname', '--label', '--label-file', '--platform', '--cpus', '--memory',
  '--add-host', '--device', '--cap-add', '--cap-drop', '--pull', '--restart', '--log-driver', '--log-opt',
  '--security-opt', '--tmpfs', '--ulimit', '--gpus', '--shm-size', '--ipc', '--pid', '--dns', '--link',
  '--expose', '--volumes-from', '--cidfile', '--runtime', '--stop-signal', '--stop-timeout', '--detach-keys',
  '--userns', '--group-add', '--attach', '--cpu-shares', '--cgroupns', '--uts', '--isolation', '--domainname',
  '--dns-search', '--dns-option', '--sysctl', '--storage-opt', '--health-cmd', '--health-interval', '--ip', '--mac-address',
  '--health-timeout', '--health-retries', '--health-start-period', '--health-start-interval', '--health-on-failure',
  '--health-startup-cmd', '--health-startup-interval', '--health-startup-retries', '--health-startup-success',
  '--health-startup-timeout',
])
// A short option, alone or last in a group (`-v x`, `-itv x`), whose value follows.
const SHORT_ARG = /^-[a-zA-Z]*[evpwuhlmac]$/

// Option values a container runs as a shell command.
const CONTAINER_SCRIPTS = ['--health-cmd', '--health-startup-cmd']

// An `--entrypoint` value: podman takes a JSON array (`["sops","-d"]`) as
// the program and its arguments; any other value is one program name.
function entryWords(v: string): Cmd {
  if (v.trimStart().startsWith('[')) {
    try {
      const a = JSON.parse(v)
      if (Array.isArray(a)) return a.map(String)
    } catch {}
  }
  return [v]
}

// The command a container runs, from `docker run|exec|create … <image> cmd…`,
// with `--entrypoint` in front, and the commands its options hold
// (`--health-cmd`, `--health-startup-cmd`): each as words when given as a JSON
// array, as podman takes it, else as shell text. Those options are collected
// from every word after the subcommand, so an option the parser does not know
// (its value read as the image) cannot hide one. Undefined when the line
// starts no container.
function containerCmd(words: Cmd, at: number): { cmd: Cmd; scripts: string[]; argvs: Cmd[] } | undefined {
  const sub = words.findIndex((w, i) => i > at && ['run', 'exec', 'create'].includes(w))
  if (sub < 0) return undefined
  const scripts: string[] = []
  const argvs: Cmd[] = []
  for (let i = sub + 1; i < words.length; i++) {
    const w = words[i]!
    const eq = w.indexOf('=')
    const name = eq > 0 ? w.slice(0, eq) : w
    const val = eq > 0 ? w.slice(eq + 1) : words[i + 1]
    if (val === undefined) continue
    // `--entrypoint` too, so a JSON array after an option the image scan
    // does not know (its value read as the image) is still judged.
    if (name === '--entrypoint') argvs.push(entryWords(val))
    if (!CONTAINER_SCRIPTS.includes(name)) continue
    const argv = entryWords(val)
    if (argv.length === 1 && argv[0] === val) scripts.push(val)
    else argvs.push(argv)
  }
  let entry: Cmd = []
  for (let i = sub + 1; i < words.length; i++) {
    const w = words[i]!
    if (w === '--') continue
    if (!w.startsWith('-')) return { cmd: [...entry, ...words.slice(i + 1)], scripts, argvs }
    const eq = w.indexOf('=')
    const name = eq > 0 ? w.slice(0, eq) : w
    const val = eq > 0 ? w.slice(eq + 1) : words[i + 1]
    if (name === '--entrypoint' && val !== undefined) entry = entryWords(val)
    if (CONTAINER_ARGS.has(w) || SHORT_ARG.test(w)) i++
  }
  return { cmd: entry, scripts, argvs }
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish'])
// Builtins that set or export variables.
const ASSIGNERS = new Set(['export', 'declare', 'typeset', 'readonly', 'local', 'set'])
const GIT_CONFIG_ENV = /^(GIT_CONFIG_PARAMETERS|GIT_CONFIG_COUNT|GIT_CONFIG_KEY_[A-Za-z0-9_]*|GIT_CONFIG_VALUE_[A-Za-z0-9_]*)(=|$)/
const base = (w: string) => w.slice(w.lastIndexOf('/') + 1)

// What the guard knows of a file a command runs: its text, `false` for a file
// that holds no script (a binary, a directory), `undefined` for no such file,
// or `null` when it cannot be read (too large, or named through a variable or
// a glob). `run` is true for a file the command runs by its path (`bash f`,
// `source f`, `./f`), false for a file that may reach a shell on its stdin
// (`cat f | sh`).
// `moved` is true when a `cd` in the line may have moved the shell away from
// the directory the path is read under: the file cannot be checked.
// `script` is true for a path a script file names, not the line itself.
// Inside a script file a path the guard cannot resolve (a variable, a
// substitution, a glob, a missing file, a relative path after a `cd`, in the
// script or on the line before it) is skipped, not denied: the model writes
// the line, not the repo's build scripts, and masking is the backstop.
// `guess` is true under the text of a file a script names next to a shell on
// stdin (`/etc/fstab` in bash_completion): it may be data, so a file it names
// that cannot be read is skipped too.
export type Files = ((path: string, run: boolean, moved?: boolean, script?: boolean | 'guess') => string | false | null | undefined) & { script?: true; text?: true; moved?: boolean; chain?: Set<string>; guess?: true }

// Text that may be remote or data (`ssh host "…"`, a git config value, a
// container command) is judged by its words only, not against local files.
// Inside a script file it keeps the script's leniency (nesting past the limit
// is skipped), so it gets a reader that names no file instead of none.
const TEXT_IN_SCRIPT: Files = Object.assign(() => undefined, { script: true as const, text: true as const })
const asText = (files?: Files): Files | undefined => (files?.script ? TEXT_IN_SCRIPT : undefined)

// The `files` a script's own text is judged with. `chain` holds the texts
// being judged, so a script that names itself (`configure` mentions
// `configure`) is judged once, not again and again up to the depth limit.
const inScript = (files: Files, moved: boolean, text: string, guess = false): Files => {
  const g = guess || files.guess === true
  return Object.assign((p: string, r: boolean, m?: boolean, s?: boolean | 'guess') => files(p, r, m, g || s === 'guess' ? 'guess' : true), {
    script: true as const,
    moved: moved || files.moved === true,
    chain: new Set([...(files.chain ?? []), text]),
    ...(g ? { guess: true as const } : {}),
  })
}

// A path that names no fixed file: a variable, a substitution or a glob.
const UNRESOLVED = /[$`*?[\]{}]/

// What a shell runs of a file: false for a binary (an ELF, Mach-O or fat
// magic), otherwise the text with any NUL removed. bash refuses a file with a
// NUL before its first newline, but dash (`sh` on Linux), `source` and a shell
// on stdin run it, and the guard cannot tell which shell `sh` is, so only the
// magic counts. UTF-8 decoding turns Mach-O and fat magics into U+FFFD, so a
// text that starts with U+FFFD and holds a NUL in its first 8 bytes counts too.
export function scriptText(raw: string): string | false {
  if (/^(\x7fELF|\xfe\xed\xfa[\xce\xcf]|[\xce\xcf]\xfa\xed\xfe|\xca\xfe\xba\xbe)/.test(raw)) return false
  if (raw.startsWith('\uFFFD') && raw.slice(0, 8).includes('\0')) return false
  return raw.replaceAll('\0', '')
}

const SHELL_OPT_ARG = new Set(['-o', '+o', '-O', '+O'])
const SHELL_FILE_OPTS = new Set(['--rcfile', '--init-file'])
const INPUT = /^\d*<$/
const INPUT_AT = /^\d*<([^<&(].*)$/
const MOVES = new Set(['cd', 'pushd', 'popd'])
// Words that open a compound command (`if true; then bash f; fi`, `{ bash f; }`,
// `! bash f`, `function f { bash f; }`): the command starts after them.
const RESERVED = new Set(['if', 'then', 'elif', 'else', 'do', 'while', 'until', '!', '{'])
function body(words: Cmd): Cmd {
  let i = 0
  while (i < words.length) {
    const w = words[i]!
    if (RESERVED.has(w)) i++
    else if (w === 'function') i += 2
    else if (/^[A-Za-z_][\w.-]*\(\)$/.test(w)) i++
    else break
  }
  return words.slice(i)
}

// Commands that a program on the line runs through a local shell or directly:
// `git bisect run`, `git submodule foreach` (in each submodule), `find -exec`
// and `-ok` (`-execdir` and `-okdir` in each file's directory), and `watch`.
// git and watch join the words and hand them to a shell, so they are parsed
// as a line. `moved` is true when the command runs in another directory.
function runTails(words: Cmd): { cmds: Cmd[]; moved: boolean }[] {
  const w = body(words)
  const at = program(w)
  if (at < 0) return []
  const b = base(w[at]!)
  const rest = w.slice(at + 1)
  if (b === 'git') return gitRuns(w, at).local.map(l => ({ cmds: parse(l.cmd.join(' ')).cmds, moved: l.moved }))
  if (b === 'watch') {
    // `-x` runs the words directly, with no shell.
    let k = 0
    let exec = false
    for (; k < rest.length && rest[k]!.startsWith('-'); k++) {
      if (rest[k] === '--exec' || /^-[a-zA-Z]*x/.test(rest[k]!)) exec = true
      if (['-n', '--interval', '-q', '--equexit'].includes(rest[k]!)) k++
    }
    return k < rest.length ? [{ cmds: exec ? [rest.slice(k)] : parse(rest.slice(k).join(' ')).cmds, moved: false }] : []
  }
  const out: { cmds: Cmd[]; moved: boolean }[] = []
  if (b === 'find')
    for (let i = 0; i < rest.length; i++) {
      const o = rest[i]!
      if (!['-exec', '-execdir', '-ok', '-okdir'].includes(o)) continue
      let j = i + 1
      while (j < rest.length && rest[j] !== ';' && rest[j] !== '+') j++
      out.push({ cmds: [rest.slice(i + 1, j)], moved: o.endsWith('dir') })
      i = j
    }
  return out
}

// The scripts a command hands a shell or `eval` as text (`sh -c '…'`,
// `eval …`), at any word, so a wrapper in front does not hide them.
function inlineScripts(words: Cmd): string[] {
  const out: string[] = []
  for (let i = 0; i < words.length; i++) {
    const b = base(words[i]!)
    if (!SHELLS.has(b) && b !== 'eval') continue
    const rest = words.slice(i + 1)
    const c = rest.findIndex(a => /^-[a-z]*c[a-z]*$/.test(a))
    const script = b === 'eval' ? rest.join(' ') : c >= 0 ? rest[c + 1] : undefined
    if (script !== undefined) out.push(script)
    // `bash <<< "…"` runs the here-string.
    if (b !== 'eval')
      for (const [k, a] of rest.entries()) {
        const h = a.match(HERE_STRING)
        const t = h && (h[1] || rest[k + 1])
        if (t) out.push(t)
      }
  }
  return out
}

// The commands of the substitutions in a text (`$(cat f)`, `` `cat f` ``):
// what they print is run when the text is a shell's script.
const substitutions = (text: string): Cmd[] =>
  [...text.matchAll(/\$\(([^]*?)\)|`([^`]*)`/g)].flatMap(m => parse(m[1] ?? m[2] ?? '').cmds)

// Options of xargs that take the next word as their value.
const XARGS_ARGS = new Set(['-d', '-E', '-L', '-n', '-P', '-s', '--delimiter', '--eof', '--max-args', '--max-chars', '--max-lines', '--max-procs', '--process-slot-var'])

// The script files one command runs, whether a shell reads its script from
// stdin, and the file it runs as a program (`./f`), which runs as a shell
// script only when its `#!` line names no other interpreter. The tools the
// guard judges by name keep their rules: their own file (`./bin/kilo-secrets
// list`) is not read.
function runsFiles(words: Cmd): { paths: string[]; stdin: boolean; exec?: string } {
  const none = { paths: [], stdin: false }
  words = body(words)
  const at = program(words)
  if (at < 0) return none
  // xargs hands its input (stdin, or the file of `-a`) to the command as
  // words. When they are the script of a shell -c (no script word, or one
  // that is just the replace string, `xargs -I{} sh -c {}`), that shell counts
  // as one on stdin and the `-a` file as its input.
  const x = words.findIndex(w => base(w) === 'xargs')
  if (x >= 0 && x < at) {
    const inputs: string[] = []
    let replace: string | undefined
    let i = x + 1
    for (; i < words.length && words[i]!.startsWith('-'); i++) {
      const w = words[i]!
      if (w === '--') {
        i++
        break
      }
      const m = w.match(/^(?:-a|--arg-file=?)(.*)$/)
      const r = w.match(/^(?:-I|--replace=?)(.*)$/) ?? w.match(/^-i(.*)$/)
      if (m) {
        const f = m[1] || words[++i]
        if (f !== undefined) inputs.push(f)
      } else if (r) replace = r[1] || (w === '-I' ? words[++i] ?? '' : '{}')
      else if (XARGS_ARGS.has(w)) i++
    }
    const inner = body(words.slice(i))
    const k = program(inner)
    const got = runsFiles(words.slice(i))
    if (k >= 0 && SHELLS.has(base(inner[k]!))) {
      const rest = inner.slice(k + 1)
      const c = rest.findIndex(a => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a))
      if (c >= 0 && (c + 1 >= rest.length || rest[c + 1] === replace)) return { paths: [...got.paths, ...inputs], stdin: true }
    }
    return got
  }
  const prog = words[at]!
  const b = base(prog)
  const args = words.slice(at + 1)
  if (SHELLS.has(b)) {
    // A redirect gives the shell its script on stdin: from a file, which is
    // read, from the stdin of the line, or from /dev/null, which runs nothing.
    // A here-string (`<<<`) is a script on stdin, judged as an inline script.
    const paths: string[] = []
    let piped = false
    const input = (p: string) => {
      if (/^\/dev\/(stdin|fd\/0)$/.test(p)) piped = true
      else if (p !== '/dev/null') paths.push(p)
    }
    const redirects = [...words.slice(0, at), ...args]
    for (let i = 0; i < redirects.length; i++) {
      const a = redirects[i]!
      if (HERE_STRING.test(a)) piped = true
      if (INPUT.test(a)) {
        if (i + 1 < redirects.length) input(redirects[++i]!)
        continue
      }
      const m = a.match(INPUT_AT)
      if (m) input(m[1]!)
    }
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!
      // -c runs the next word, judged as a line; -s reads stdin and takes the
      // words after it as arguments.
      // -c with no script word takes it from xargs (`cat f | xargs -0 sh -c`).
      if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(a)) return { paths, stdin: i + 1 >= args.length }
      if (/^-[a-zA-Z]*s[a-zA-Z]*$/.test(a)) break
      if (SHELL_FILE_OPTS.has(a)) {
        if (i + 1 < args.length) paths.push(args[++i]!)
        continue
      }
      if (SHELL_OPT_ARG.has(a) || REDIRECT_OP.test(a)) {
        i++
        continue
      }
      if (REDIRECT.test(a)) continue
      if (a === '--') {
        if (i + 1 < args.length) return { paths: [...paths, args[i + 1]!], stdin: false }
        break
      }
      if (/^[-+]/.test(a)) continue
      return { paths: [...paths, a], stdin: false }
    }
    // No script named: the shell reads one from stdin, or from a redirect.
    return { paths, stdin: piped || paths.length === 0 }
  }
  if (b === 'source' || b === '.') return { paths: args.length ? [args[0]!] : [], stdin: false }
  // `eval $(cat f)`: an unquoted substitution leaves eval with no words here,
  // and it runs what the substitution prints.
  if (b === 'eval') return { paths: [], stdin: args.length === 0 }
  if (prog.includes('/') && !FILE_TOOLS.has(b) && b !== 'security') return { paths: [], stdin: false, exec: prog }
  return none
}

// A `#!` line that names an interpreter other than a shell (`node`, `python`):
// such a file is not judged as shell. A file without one runs as sh.
function otherInterpreter(text: string): boolean {
  const m = text.match(/^#!\s*(\S+)(?:[ \t]+(\S+))?/)
  if (!m) return false
  const name = base(m[1]!) === 'env' && m[2] ? base(m[2]) : base(m[1]!)
  return !SHELLS.has(name)
}

// Script files of the line are judged as lines of their own. A file that runs
// and cannot be read is denied: it cannot be checked. After a `cd` in the line
// a relative path may name another file than the one read, so it is denied too
// (a loop that runs the `cd` first on a later pass is not seen).
function scriptsRead(cmds: Cmd[], depth: number, files: Files, bodies: Body[] = []): boolean {
  if (depth > 4) return files.script !== true
  const isMove = (c: Cmd) => {
    const b = body(c)
    const at = program(b)
    return at >= 0 && MOVES.has(base(b[at]!))
  }
  // A shell on stdin may read a file named anywhere in the line, so any `cd`
  // counts there; a script named by its path moves only after a `cd` before it.
  const lenient = files.script === true
  const relative = (p: string) => !p.startsWith('/') && !p.startsWith('~')
  const anyMove = files.moved === true || cmds.some(isMove)
  let moves = files.moved === true
  const anyStdin = bodies.length > 0 && cmds.some(c => runsFiles(c).stdin)
  const judge = (p: string, run: boolean, exec = false): boolean => {
    if (lenient && (UNRESOLVED.test(p) || (moves && relative(p)))) return false
    if (moves && relative(p)) return files(p, run, true), true
    const t = files(p, run)
    if (t === null && files.guess) return false
    if (t === null || (run && t === undefined)) return !(lenient && t === undefined)
    if (typeof t !== 'string' || (exec && otherInterpreter(t)) || files.chain?.has(t)) return false
    return readsKeychain(t, depth + 1, inScript(files, moves, t))
  }
  for (const [i, c] of cmds.entries()) {
    const { paths, stdin, exec } = runsFiles(c)
    if (paths.some(p => judge(p, true)) || (exec !== undefined && judge(exec, true, true))) return true
    // A command a program runs is judged like a line of its own, after a `cd`
    // when it runs in another directory.
    for (const t of runTails(c)) if (scriptsRead(moves || t.moved ? [['cd'], ...t.cmds] : t.cmds, depth + 1, files)) return true
    // `eval "$(cat f)"`, `bash -c "$(< f)"`: what the substitution prints is
    // the script, so the files its commands name are judged like the producers
    // of a shell on stdin. A shell in a container runs there and is left out.
    const cb = body(c)
    const cp = program(cb)
    if (!(cp >= 0 && CONTAINERS.has(base(cb[cp]!))))
      for (const s of inlineScripts(c)) {
        const subs = substitutions(s)
        if (subs.length && scriptsRead([...(moves ? [['cd']] : []), ...subs, ['sh']], depth + 1, files)) return true
      }
    // An unquoted heredoc expands its substitutions before a shell reads it
    // (`bash <<EOF` with `$(cat f)` in it), like `bash -c "$(cat f)"`.
    for (const b of bodies)
      if (b.cmd === c && !b.quoted && (c.some(w => SHELLS.has(base(w))) || anyStdin)) {
        const subs = substitutions(b.body)
        if (subs.length && scriptsRead([...(moves ? [['cd']] : []), ...subs, ['sh']], depth + 1, files)) return true
      }
    // A shell that reads stdin may get any file another command of the line
    // names: each word that names a file is judged, flags and programs aside.
    if (stdin)
      for (const [j, o] of cmds.entries()) {
        if (j === i) continue
        const at = program(o)
        for (const [k, w] of o.entries()) {
          // `$(<f)` reads f: the word stands where the program would.
          if ((k === at && !/^\d*<[^<]/.test(w)) || k < at || /^-/.test(w) || /^\d*>/.test(w)) continue
          const p = w.replace(/^\d*</, '')
          if (lenient && (UNRESOLVED.test(p) || (anyMove && relative(p)))) continue
          const t = anyMove && !lenient ? files(w, false, true) : files(p, false)
          // Inside a script such a word is best effort: one that cannot be
          // read (`/swapfile` in bash_completion) is skipped.
          if ((t === null && !lenient) || (typeof t === 'string' && !files.chain?.has(t) && readsKeychain(t, depth + 1, inScript(files, anyMove, t, lenient)))) return true
        }
      }
    // A `cd` moves the shell for the commands after it.
    if (isMove(c)) moves = true
  }
  return false
}

// Judged by the words, not by the program name, so a wrapper with options
// (`env -i`, `sudo -u x`) or a program held in a variable is still caught.
function cmdReads(words: Cmd, depth: number, files?: Files): boolean {
  // Past the nesting limit a command is not judged, so it is denied, as
  // readsKeychain does: `git bisect run` or `docker run img` nested deeper
  // must not fall back to treating git or the container as a reader. Inside a
  // script file it is skipped instead, like a path that cannot be resolved.
  if (depth > 4) return files?.script !== true
  const flags = words.filter(a => /^-[a-zA-Z]+$/.test(a))
  if (words.some(w => /^find-(generic|internet)-password$/.test(w)) && flags.some(f => /[wg]/.test(f))) return true
  if (words.includes('dump-keychain') && flags.some(f => f.includes('d'))) return true
  const at = words.findIndex(w => base(w) === 'security')
  if (at >= 0) {
    const args = words.slice(at + 1)
    const sub = args.findIndex(a => !a.startsWith('-'))
    const pre = sub < 0 ? args : args.slice(0, sub)
    if (pre.some(a => /^-[a-z]*i/.test(a))) return true
    if (sub >= 0 && ['export', 'interactive'].includes(args[sub]!)) return true
  }
  // The file backend. A wrapper can sit in front of a tool (`stdbuf sops`,
  // `find -exec sops`), and no list holds every wrapper, so each word that
  // names a tool is judged with the words after it. Programs that only search
  // or describe (`rg sops`, `git grep sops`) are left alone.
  const at2 = program(words)
  const prog = at2 < 0 ? '' : base(words[at2]!)
  // git's config from the environment is judged only when it is set in front
  // of the git it reaches. Set anywhere else (exported, declared, a bare
  // assignment, in front of another program) it may reach a later git unseen,
  // so the command is denied.
  if (prog !== 'git') {
    const scope = at2 < 0 || ASSIGNERS.has(prog) ? words : words.slice(0, at2)
    if (scope.some(w => GIT_CONFIG_ENV.test(w))) return true
  }
  if (prog === 'git') {
    const { scripts, data, tails, deny } = gitRuns(words, at2)
    if (deny || scripts.some(s => readsKeychain(s, depth + 1, files)) || data.some(s => readsKeychain(s, depth + 1, asText(files))) || tails.some(t => cmdReads(t, depth + 1, files))) return true
  }
  // A container runs the command after the image (or the container of `exec`)
  // like any wrapper, so that command is judged on its own. It runs inside the
  // container, so it is judged as text, not against local files.
  if (CONTAINERS.has(prog)) {
    const c = containerCmd(words, at2)
    if (c && c.cmd.length > 0 && cmdReads(c.cmd, depth + 1, asText(files))) return true
    if (c && c.scripts.some(s => readsKeychain(s, depth + 1, asText(files)))) return true
    if (c && c.argvs.some(a => a.length > 0 && cmdReads(a, depth + 1, asText(files)))) return true
  }
  if (!READERS.has(prog)) {
    for (let i = 0; i < words.length; i++) {
      const tool = base(words[i]!)
      if (!FILE_TOOLS.has(tool)) continue
      const args = words.slice(i + 1)
      const sub = args.find(a => !a.startsWith('-'))
      // kilo-secrets: only the commands that print no value may run.
      if (tool === 'kilo-secrets' && sub !== undefined && !['list', 'meta', 'export', 'set', 'sync'].includes(sub)) return true
      // set and sync run git and sops, which take commands and keys from their
      // environment. kilo-secrets trims it; here the line itself must give them
      // nothing: the program is the first word of a command of the line itself,
      // with no assignment in front, no wrapper around it, and no shell, heredoc
      // or substitution that runs it one level down with an environment set above.
      if (tool === 'kilo-secrets' && (sub === 'set' || sub === 'sync') && (i !== 0 || depth > 0)) return true
      // sops: its default action opens the decrypted file, and a flag can
      // decrypt in several spellings, so only the commands that never decrypt may run.
      if (tool === 'sops') {
        const safe = sub !== undefined && ['encrypt', 'updatekeys', 'filestatus', 'groups'].includes(sub)
        const info = sub === undefined && args.every(a => ['--version', '-v', '--help', '-h'].includes(a))
        if (!safe && !info) return true
        if (args.some(a => /^(-d|--decrypt)(=|$)/.test(a))) return true
      }
      if ((tool === 'age' || tool === 'rage') && args.some(a => /^--decrypt(=|$)/.test(a) || /^-[a-zA-Z]{0,3}d[a-zA-Z]{0,3}$/.test(a))) return true
    }
    // An argument that holds a whole command (`env -S "…"`, `script -c "…"`,
    // `watch "…"`) is judged as one. Such a word may as well be remote text
    // (`ssh host "…"`) or data, so it is judged as text, not against local files.
    for (const w of words) if (/\s/.test(w) && readsKeychain(w, depth + 1, asText(files))) return true
  }
  // The age identity file opens every secret. Programs that only look at the
  // file's name or mode, and change nothing, may take its path; masking covers the other routes.
  if (!KEY_PATH_SAFE.has(prog) && words.some(w => /sops\/age(\/|$)/.test(w))) return true
  // A shell in a container runs there: its script is judged as text.
  for (const script of inlineScripts(words)) if (readsKeychain(script, depth + 1, CONTAINERS.has(prog) ? asText(files) : files)) return true
  return false
}

// A command line that may have changed the encrypted file, so the values to
// mask must be read again before its result is shown. Only the form the guard
// lets through counts: `kilo-secrets set` or `sync` as a command of the line.
// A line that cannot be parsed counts too: a refresh too many costs one read.
export function writesFile(command: string): boolean {
  try {
    return parse(command).cmds.some(c => {
      if (c.length === 0 || base(c[0]!) !== 'kilo-secrets') return false
      const sub = c.slice(1).find(a => !a.startsWith('-'))
      return sub === 'set' || sub === 'sync'
    })
  } catch {
    return true
  }
}

// Variables that steer git, sops, Python or the loader. A line that writes the
// file may not name one, however it is set: an assignment, `export`, `declare`.
// Reading one (`$HOME`, `${PATH}`) is fine.
const STEERS = /(^|[^A-Za-z0-9_${])(GIT_\w*|SOPS_\w*|PYTHON\w*|LD_\w*|DYLD_\w*|XDG_\w*|SSH_ASKPASS|PATH|HOME|EDITOR|VISUAL|PAGER)\b/

export function readsKeychain(command: string, depth = 0, files?: Files): boolean {
  if (depth > 4) return files?.script !== true
  if (depth === 0 && STEERS.test(command) && writesFile(command)) return true
  const { cmds, subs, bodies } = parse(command)
  return (
    (files !== undefined && files.text !== true && scriptsRead(cmds, depth, files, bodies)) ||
    cmds.some(c => cmdReads(c, depth, files)) ||
    subs.some(s => readsKeychain(s, depth + 1, files)) ||
    // A heredoc is data unless its consumer is a shell, which runs it.
    bodies.some(b => b.cmd.some(w => SHELLS.has(base(w))) && readsKeychain(b.body, depth + 1, files))
  )
}

// The Bash guard as the hook calls it: a guard that throws denies, so an
// input the parser cannot handle never runs unjudged.
export function bashDenied(command: string, judge: (c: string) => boolean = readsKeychain): boolean {
  try {
    return judge(command)
  } catch {
    return true
  }
}

// A shell text without its comments: an unquoted `#` that starts a word, up
// to the end of the line. A comment cannot rewrite a file.
export function uncommented(text: string): string {
  let out = ''
  // The index of the last character a backslash escaped (`\$'…'` is no `$'`).
  let escaped = -1
  // The same `${…}` and backquote rules as parse.
  let braces = 0
  let inTick = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!
    if (c === '\\') {
      out += text.slice(i, i + 2)
      escaped = ++i
    } else if (c === "'" || c === '"') {
      // `$'…'` takes backslash escapes; '…' takes none; "…" takes some.
      const esc = c === '"' || (text[i - 1] === '$' && escaped !== i - 1)
      let j = i + 1
      while (j < text.length && text[j] !== c) j += esc && text[j] === '\\' ? 2 : 1
      out += text.slice(i, j + 1)
      i = j
    } else if (c === '#' && braces === 0 && commentStart(text, i)) {
      const j = commentEnd(text, i, inTick)
      if (j < 0) break
      i = j - 1
    } else {
      if (c === '`') inTick = !inTick
      else if (c === '{' && text[i - 1] === '$') braces++
      else if (c === '}' && braces > 0) braces--
      out += c
    }
  }
  return out
}

// How many times a file's name stands as a word, or the last part of a path,
// in a text, comments aside.
function mentions(text: string, name: string): number {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return [...uncommented(text).matchAll(new RegExp(`(?<![A-Za-z0-9_.-])${n}(?![A-Za-z0-9_.-])`, 'g'))].length
}

// The Bash guard for the script files a line runs, as the hook calls it:
// `reads` when a script would print a value, `unchecked` when a script cannot
// be checked, undefined when the line may run. `read` reads a file the way the
// shell would find it; it is asked for each file the judgment needs, in rounds,
// so the files a script runs are read as well. A script whose name the line or
// another script names again may be rewritten before it runs (`cp x f.sh;
// bash f.sh`), so it counts as unchecked.
export async function scriptsDenied(command: string, read: (path: string) => Promise<string | false | null | undefined>): Promise<'reads' | 'unchecked' | undefined> {
  const known = new Map<string, string | false | null | undefined>()
  for (let round = 0; round < 8; round++) {
    const missing = new Set<string>()
    const runs = new Set<string>()
    // Every script judged, nested ones included: one may rewrite a file the
    // line runs.
    const scripts = new Set<string>()
    let moved = false
    let unread = false
    const files: Files = (p, run, m, script) => {
      if (m) {
        moved = true
        return null
      }
      if (!known.has(p)) {
        // Inside a script the reads are best effort within the budget of 64
        // files, like any path the guard cannot resolve there (see Files); a
        // word a shell on stdin may read gets the first half only, so the
        // files the script runs keep the rest.
        if (script && known.size + missing.size >= (run ? 64 : 32)) return false
        missing.add(p)
        return false
      }
      const t = known.get(p)
      // A name a script repeats is not checked for a rewrite (see Files).
      if (!script && (typeof t === 'string' || t === null || (run && t === undefined))) runs.add(p)
      if (run && typeof t === 'string') scripts.add(p)
      if (script === true && run && t === null) unread = true
      return t
    }
    const denied = bashDenied(command, c => readsKeychain(c, 0, files))
    if (missing.size > 0) {
      if (known.size + missing.size > 64) return 'unchecked'
      const got = await Promise.all([...missing].map(p => read(p).catch(() => null)))
      ;[...missing].forEach((p, i) => known.set(p, got[i]))
      continue
    }
    if (moved || unread) return 'unchecked'
    for (const p of runs) {
      if (typeof known.get(p) !== 'string') return 'unchecked'
      const texts = [command, ...[...scripts].filter(o => o !== p).map(o => known.get(o)).filter(t => typeof t === 'string')]
      if (texts.reduce((n, t) => n + mentions(t, base(p)), 0) > 1) return 'unchecked'
    }
    return denied ? 'reads' : undefined
  }
  return 'unchecked'
}
