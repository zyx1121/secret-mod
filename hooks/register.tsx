import { atom, read, update } from 'claude-code'
import type { Register } from 'claude-code'

import type { SecretMeta, SecretRequest } from '../types'
import { envFor, envPrefix, FIELD, globalValues, type Item, keychainAttr, MIN_GLOBAL, mask, maskDeep, metaKey, pairValues, parseDump, parseItems, parseMeta, PREFIX, readsKeychain, scriptsDenied, scriptText, toHex, variants, writesFile, bashDenied } from './secrets'

// Values never leave this module: the model gets names, env var names and
// masked output only.

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/
const MAX_OUTPUT = 30_000

const pending = atom({ plugin: 'secret-mod', key: 'pending' } as const, [] as SecretRequest[])

// Typed values of the open form, keyed by request id then field.
const drafts: Record<string, Record<string, string>> = {}

const text = (s: string) => ({ result: s })
const fail = (s: string) => ({ result: s, isError: true as const })
const quote = (s: string) => `"${s.replace(/["\\\n]/g, ' ')}"`

// Where the secrets live. On macOS: the login keychain. On any other system:
// the encrypted file that `kilo-secrets` decrypts with this machine's own age
// key. That file is the source every machine shares: `kilo-secrets set` writes
// a secret into it and pushes it. The form stays on macOS: no client of a
// session on such a machine can type into it.
type Backend = 'keychain' | 'file'
let backend: Backend | undefined
// Only a probe that succeeded is kept: a failed one throws, so the caller
// withholds its result, and the next call probes again.
async function where($: any): Promise<Backend> {
  if (backend) return backend
  const r = await $.process.run(['uname', '-s'])
  const os = String(r.stdout).trim()
  if (r.exitCode !== 0 || !os) throw new Error('uname failed')
  return (backend = os === 'Darwin' ? 'keychain' : 'file')
}

const NO_FORM =
  'secret-mod: there is no form on this machine. A value that a command produces (a token an API returns) goes in with ' +
  '`<command> | kilo-secrets set <name> --account <account> --comment "<what it is>"` through the run tool; it must not pass through the conversation. ' +
  'A value Loki has to type is saved on the Mac (workbench) and arrives here within a few minutes.'
// On the file backend no dialog reaches a person, so the caller restates the
// name in `confirm` to say Loki asked for this delete. The file keeps a
// tombstone: every machine learns of the removal, and the Mac's next restore
// deletes its keychain copy.
const FILE_DELETE_CONFIRM =
  'secret-mod: no dialog reaches Loki on this machine. Delete only a secret Loki asked to delete, and pass the same name in confirm.'

// Neither listing prints a value: `security dump-keychain` without -d gives
// attributes only, and `kilo-secrets meta` gives name, account and comment.
async function listItems($: any): Promise<Item[]> {
  if ((await where($)) === 'file') {
    const r = await $.process.run(['kilo-secrets', 'meta'], { timeoutMs: 20_000 })
    if (r.exitCode !== 0) throw new Error('kilo-secrets meta failed')
    return parseMeta(r.stdout)
  }
  const { stdout } = await $.process.run(['security', 'dump-keychain'], { timeoutMs: 20_000 })
  return parseItems(stdout)
}

async function readValue($: any, name: string, timeoutMs = 30_000): Promise<string | undefined> {
  if ((await where($)) === 'file') {
    // kilo-secrets writes the value as stored: there is no added newline to strip.
    const r = await $.process.run(['kilo-secrets', 'get', PREFIX + name], { timeoutMs })
    return r.exitCode === 0 ? r.stdout : undefined
  }
  const r = await $.process.run(['security', 'find-generic-password', '-s', PREFIX + name, '-w'], { timeoutMs })
  return r.exitCode === 0 ? r.stdout.replace(/\n$/, '') : undefined
}

async function readAccount($: any, name: string): Promise<string> {
  if ((await where($)) === 'file') {
    const r = await $.process.run(['kilo-secrets', 'get', PREFIX + name, 'account'])
    return r.exitCode === 0 ? r.stdout : ''
  }
  const r = await $.process.run(['security', 'find-generic-password', '-s', PREFIX + name])
  return keychainAttr(r.stdout, 'acct')
}

// An age identity decrypts the whole encrypted file, so it is masked like a
// secret. sops takes it from SOPS_AGE_KEY or from the key file, which may sit
// under XDG_CONFIG_HOME.
async function readAgeKeys($: any): Promise<string[]> {
  const r = await $.process.run(
    ['sh', '-c', 'printf "%s\\n" "${SOPS_AGE_KEY:-}"; cat "${SOPS_AGE_KEY_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/sops/age/keys.txt}" "$HOME/.config/sops/age/keys.txt" 2>/dev/null; true'],
    { timeoutMs: 5_000 },
  )
  return String(r.stdout).match(/AGE-SECRET-KEY-[A-Z0-9]+/g) ?? []
}

// Every kilo/ value with its encodings, for masking other tools' results.
// Values only accumulate, so a value that changed stays masked in both forms.
// A refresh lists the keychain (one fast call) and reads only items whose
// modification date changed; it is awaited once the cache is older than the TTL,
// or as soon as the store's file changed (see `revision`).
const KNOWN_TTL = 15_000
const values = new Map<string, Set<string>>()
const seen = new Map<string, string>()
// Age identities, kept apart from `values` so no secret name can replace them.
const identities = new Set<string>()
let known: { name: string; values: string[] }[] = []
let ready = false
let loadedAt = 0
let loading: Promise<void> | undefined

// The file that holds the secrets: the encrypted file next to kilo-secrets
// (its `bin/` sits in the repository that holds kilo.enc.json), or the login
// keychain's database. Its size and modification time are checked before every
// result, so a value another machine or command stored is masked at once, not
// after the TTL. Found again on every load, so a moved store is followed; the
// TTL alone covers a store not found, and a rewrite that keeps size and time.
let storePath: string | undefined
let loadedRevision: string | undefined

async function findStore($: any): Promise<string | undefined> {
  if ((await where($)) === 'file') {
    const r = await $.process.run(['sh', '-c', 'command -v kilo-secrets'], { timeoutMs: 5_000 })
    const bin = String(r.stdout).trim()
    if (r.exitCode !== 0 || !bin.startsWith('/')) return undefined
    const real = (await $.fs.stat(bin, { resolve: true }))?.realPath as string | undefined
    if (!real) return undefined
    const repo = real.split('/').slice(0, -2).join('/')
    if (!repo) return undefined
    return `${repo}/kilo.enc.json`
  }
  const r = await $.process.run(['sh', '-c', 'printf %s "$HOME"'], { timeoutMs: 5_000 })
  const home = String(r.stdout).trim()
  if (r.exitCode !== 0 || !home.startsWith('/')) return undefined
  return `${home}/Library/Keychains/login.keychain-db`
}

// The store's revision, or undefined when it cannot be read: a store read at
// the last load that cannot be read now counts as changed, and is loaded again.
async function revision($: any): Promise<string | undefined> {
  if (!storePath) return undefined
  try {
    const st = await $.fs.stat(storePath)
    return `${st.mtimeMs}:${st.size}`
  } catch {
    return undefined
  }
}

function remember(name: string, value: string, account: string): void {
  const set = values.get(name) ?? new Set<string>()
  for (const v of [...globalValues(name, value), ...pairValues(name, value, account, MIN_GLOBAL)]) for (const x of variants(v)) set.add(x)
  values.set(name, set)
}

async function loadKnown($: any): Promise<void> {
  const file = (await where($)) === 'file'
  // Read before the values: a change during the load is seen on the next check.
  try {
    storePath = await findStore($)
  } catch {
    storePath = undefined
  }
  const rev = await revision($)
  // The file backend cannot decrypt without an identity: when this read finds
  // none it failed, and a result that held the identity would pass unmasked.
  // On macOS the keychain does not need one, so a failed read there is skipped.
  let keys: string[] = []
  try {
    keys = await readAgeKeys($)
  } catch (err) {
    if (file) throw err
  }
  if (file && keys.length === 0) throw new Error('no age identity found')
  for (const k of keys) for (const x of variants(k)) identities.add(x)
  if (file) {
    // One decryption gives the names and the values of the same snapshot. One
    // read per item is too slow for the first tool call of a session to wait on.
    const r = await $.process.run(['kilo-secrets', 'dump'], { timeoutMs: 20_000 })
    if (r.exitCode !== 0) throw new Error('kilo-secrets dump failed')
    for (const it of parseDump(r.stdout)) remember(it.name, it.value, it.account)
  } else {
    for (const it of await listItems($)) {
      if (seen.get(it.name) === it.modified) continue
      let value: string | undefined
      try {
        value = await readValue($, it.name, 5_000)
      } catch {
        value = undefined
      }
      if (value === undefined) continue
      // The account comes from the listing: no extra keychain call on this path.
      remember(it.name, value, it.account)
      seen.set(it.name, it.modified)
    }
  }
  known = [...values].filter(([, set]) => set.size).map(([name, set]) => ({ name, values: [...set] }))
  if (identities.size) known.push({ name: 'age-identity', values: [...identities] })
  ready = true
  loadedAt = Date.now()
  loadedRevision = rev
}

// Starts a load after any running one, so a save is never covered by a load
// that read the keychain before it.
function startLoad($: any): Promise<void> {
  const prev = loading ?? Promise.resolve()
  const p: Promise<void> = prev
    .then(() => loadKnown($))
    // A failed refresh may have missed a new value: results are withheld until
    // a load succeeds again. The masks loaded so far are kept.
    .catch(() => {
      ready = false
    })
    .finally(() => {
      if (loading === p) loading = undefined
    })
  loading = p
  return p
}

// Resolves to true when the cache is usable: masking without it would let values through.
// A load already running may have read the store before it changed, so the
// revision is checked again after it; a store that keeps changing is let go
// after a few loads, as the TTL would.
async function ensureKnown($: any): Promise<boolean> {
  for (let i = 0; i < 3; i++) {
    if (loading) {
      await loading
      continue
    }
    const stale = Date.now() - loadedAt > KNOWN_TTL || (storePath !== undefined && (await revision($)) !== loadedRevision)
    if (!stale) break
    // Another result may have started the load while the store was read.
    if (!loading) startLoad($)
  }
  if (loading) await loading
  return ready
}

function refreshKnown($: any): void {
  void startLoad($)
}

const UNCHECKED = 'secret-mod could not read the keychain to check this result for secrets, so it withheld it.'

const DENY =
  'secret-mod: this command would print a keychain value into the conversation. ' +
  'Use mcp__secret-mod__run with secrets ["<name>"] and read the value from its env var instead; ' +
  'mcp__secret-mod__list shows the names. Reading attributes without -w or -g is fine.'

const SCRIPT_UNCHECKED =
  'secret-mod: this command runs a script file that secret-mod cannot check (it is missing, over 4 MiB, named through a variable or a glob, ' +
  'named by a relative path after a `cd`, or named again by the same command, which may rewrite it first). ' +
  'Run an existing script on its own line by its literal absolute path.'

let home: string | undefined
async function homeDir($: any): Promise<string | undefined> {
  if (home) return home
  const r = await $.process.run(['sh', '-c', 'printf %s "$HOME"'], { timeoutMs: 5_000 })
  const h = String(r.stdout).trim()
  return r.exitCode === 0 && h.startsWith('/') ? (home = h) : undefined
}

// A file a command line runs, as the guard judges it: its text, false for a
// binary or a directory, undefined for no such file, null when it cannot be
// read. A relative path is under the session's working directory, which
// follows the shell's `cd`.
async function readScript($: any, path: string): Promise<string | false | null | undefined> {
  if (path === '' || /[$`*?[\]{}]/.test(path)) return null
  if (path.startsWith('~')) {
    const h = path === '~' || path.startsWith('~/') ? await homeDir($) : undefined
    if (!h) return null
    path = h + path.slice(1)
  }
  let st
  try {
    st = await $.fs.stat(path)
  } catch {
    return undefined
  }
  if (!st || st.kind === 'other') return undefined
  if (st.kind === 'dir') return false
  // A read over 4 MiB rejects: such a file is judged by its first bytes, and
  // one that holds text is not checked.
  if (st.size > 4 * 1024 * 1024) {
    const r = await $.process.run(['head', '-c', '80', path], { timeoutMs: 5_000 })
    return r.exitCode === 0 && scriptText(String(r.stdout)) === false ? false : null
  }
  return scriptText(String(await $.fs.read(path)))
}

async function save($: any, req: SecretRequest): Promise<string | undefined> {
  const draft = drafts[req.id] ?? {}
  const account = req.account ? (draft.account ?? '').trim() : 'token'
  if (req.account && !account) return 'Fill in the account.'
  const missing = req.fields.filter(f => !draft[f])
  if (missing.length) return `Fill in ${missing.join(', ')}.`

  const [only] = req.fields
  const value =
    req.fields.length === 1 && only
      ? draft[only] ?? ''
      : JSON.stringify(Object.fromEntries(req.fields.map(f => [f, draft[f]])))
  // The value goes through stdin as hex, never through argv.
  const line = [
    'add-generic-password -U',
    `-s ${quote(PREFIX + req.name)}`,
    `-a ${quote(account)}`,
    `-l ${quote(`${PREFIX}${req.name}`)}`,
    `-j ${quote(req.purpose)}`,
    `-X ${toHex(value)}`,
  ].join(' ')
  const r = await $.process.run(['security', '-i'], { stdin: line + '\n' })
  if (r.exitCode !== 0 || /error/i.test(r.stdout + r.stderr)) return 'The keychain refused the item.'

  const meta: SecretMeta = {
    account,
    fields: req.fields,
    purpose: req.purpose,
    updatedAt: new Date().toISOString(),
  }
  await $.store.set(metaKey(req.name), meta)
  refreshKnown($)
  return undefined
}

async function finish($: any, req: SecretRequest, message: string) {
  delete drafts[req.id]
  await update($, pending, list => list.filter(r => r.id !== req.id))
  await $.prompt.submit({ text: message })
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    refreshKnown($)
    await $.tool.register({
      name: 'ask',
      description:
        'Ask Loki to type a credential into a form. The value is saved to the macOS login keychain as kilo/<name>; you never see it. Works on macOS only: elsewhere a command stores a value with `kilo-secrets set` through the run tool. Returns at once: a message arrives when Loki saves or cancels, so end your turn after calling. Then use the run tool with the name.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'System name, lowercase with hyphens, e.g. "gitlab-winfra"' },
          purpose: { type: 'string', description: 'One plain sentence saying what this credential is, in the language Loki uses (e.g. "WinFra GitLab 的個人存取權杖"). It is the form title and the keychain comment. Do not repeat the name' },
          account: { type: 'boolean', description: 'Also ask for the login identity (email, username). Default true' },
          fields: {
            type: 'array',
            items: { type: 'string' },
            description: 'Secret field names, lowercase, e.g. ["password"] or ["token"]. Default ["password"]',
          },
        },
        required: ['name', 'purpose'],
      },
    })
    await $.tool.register({
      name: 'run',
      description:
        'Run a shell command (zsh -c on macOS, bash -c elsewhere) with kilo/ secrets as env vars. For secret "nycu-portal": NYCU_PORTAL is the stored value, NYCU_PORTAL_ACCOUNT the account, and NYCU_PORTAL_<FIELD> each field of a multi-field secret. Secret values in the output are replaced by [kilo/<name>]. Never print a value on purpose.',
      inputSchema: {
        type: 'object',
        properties: {
          command: { type: 'string' },
          secrets: { type: 'array', items: { type: 'string' }, description: 'Names without the kilo/ prefix' },
          cwd: { type: 'string' },
          timeout_ms: { type: 'number', description: 'Default 120000, at most 600000' },
        },
        required: ['command', 'secrets'],
      },
    })
    await $.tool.register({
      name: 'list',
      description: 'List the kilo/ secrets in the keychain: name, account, purpose, and the env var names run sets. Never values.',
      inputSchema: { type: 'object', properties: {} },
    })
    await $.tool.register({
      name: 'delete',
      description: 'Delete kilo/<name>. On macOS Loki confirms in a dialog first. Elsewhere it is removed from the encrypted file (kilo-secrets remove) when confirm repeats the name: delete only what Loki asked to delete. To change a value, call ask with the same name instead.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Name without the kilo/ prefix' },
          confirm: { type: 'string', description: 'Off macOS: the same name again, because Loki asked for this delete' },
        },
        required: ['name'],
      },
    })
    return next(e)
  })

  on('tool.call', { tool: 'mcp__secret-mod__ask' }, async ($, e: any) => {
    const name = String(e.name ?? '').replace(/^kilo\//, '')
    if (!NAME.test(name)) return fail('name must be lowercase letters, digits and hyphens.')
    if ((await where($)) === 'file') return fail(NO_FORM)
    const fields: string[] = Array.isArray(e.fields) && e.fields.length ? e.fields.map(String) : ['password']
    if (!fields.every(f => FIELD.test(f)) || new Set(fields).size !== fields.length)
      return fail('fields must be unique lowercase names like "password" or "api_key".')
    const req: SecretRequest = {
      id: `${name}-${Date.now().toString(36)}`,
      name,
      purpose: String(e.purpose ?? ''),
      account: e.account !== false,
      fields,
      exists: (await readValue($, name)) !== undefined,
    }
    // An update keeps the stored account unless Loki edits it.
    drafts[req.id] = req.exists && req.account ? { account: await readAccount($, name) } : {}
    await update($, pending, list => [...list, req])
    $.ui.toast(`Secret form for ${PREFIX}${name} is above the prompt: click it or press ctrl+x tab.`)
    return text(
      `Form opened for ${PREFIX}${name}. End your turn now: a message arrives when Loki saves or cancels.`,
    )
  }).catch(() => fail('secret-mod: the form did not open.'))

  on('tool.call', { tool: 'mcp__secret-mod__delete' }, async ($: any, e: any) => {
    const name = String(e.name ?? '').replace(/^kilo\//, '')
    if (!NAME.test(name)) return fail('name must be lowercase letters, digits and hyphens.')
    if ((await where($)) === 'file') {
      if (String(e.confirm ?? '').replace(/^kilo\//, '') !== name) return fail(FILE_DELETE_CONFIRM)
      // argv only: no value is involved, and no shell or environment comes from the caller.
      const r = await $.process.run(['kilo-secrets', 'remove', PREFIX + name], { timeoutMs: 60_000 })
      const said = String(r.stdout ?? '').trim()
      if (r.exitCode !== 0) return fail(`kilo-secrets could not remove ${PREFIX}${name}: ${said || String(r.stderr ?? '').trim().split('\n').pop() || 'no reason given'}`)
      await $.store.delete(metaKey(name))
      refreshKnown($)
      return text(`${said ? said.replace(/\.?$/, '.') : `Removed ${PREFIX}${name}.`} The Mac's next restore deletes its keychain copy. The old value stays in the history of the encrypted file.`)
    }
    if ((await readValue($, name)) === undefined) return fail(`No keychain item ${PREFIX}${name}.`)
    let answer = 'Keep'
    try {
      answer = await $.ui.ask(`Delete ${PREFIX}${name} from the keychain?`, { options: ['Keep', 'Delete'], header: 'Secret' })
    } catch {}
    if (answer !== 'Delete') return text(`Loki kept ${PREFIX}${name}.`)
    const r = await $.process.run(['security', 'delete-generic-password', '-s', PREFIX + name])
    if (r.exitCode !== 0) return fail(`The keychain refused to delete ${PREFIX}${name}.`)
    await $.store.delete(metaKey(name))
    return text(`Deleted ${PREFIX}${name}.`)
  }).catch(() => fail('secret-mod: the delete failed.'))

  on('tool.call', { tool: 'mcp__secret-mod__list' }, async ($: any) => {
    const items = await listItems($)
    if (items.length === 0) return text('No kilo/ secrets yet.')
    const lines: string[] = []
    for (const it of items) {
      const meta = (await $.store.get(metaKey(it.name))) as SecretMeta | undefined
      const p = envPrefix(it.name)
      const env = [p, ...(it.account ? [`${p}_ACCOUNT`] : [])]
      // The file backend lists the field names itself; the keychain one saved them with the form.
      const fields = it.fields ?? meta?.fields ?? []
      if (fields.length > 1) env.push(...fields.map(f => `${p}_${f.toUpperCase()}`))
      lines.push(`- ${it.name} (account: ${it.account || '-'}) ${it.comment}\n  env: ${env.join(' ')}`)
    }
    return text(lines.join('\n'))
  }).catch(() => fail('secret-mod: listing the keychain failed.'))

  // Wraps every tool call. Bash cannot read values out of the keychain, and a
  // result that carries a kilo/ value, failed calls included, is masked.
  on('tool.call', async ($, e: any, next) => {
    if (e.tool === 'Bash' && typeof e.command === 'string' && bashDenied(e.command)) return { deny: DENY }
    if (e.tool === 'Bash' && typeof e.command === 'string') {
      const s = await scriptsDenied(e.command, p => readScript($, p)).catch(() => 'unchecked' as const)
      if (s) return { deny: s === 'reads' ? DENY : SCRIPT_UNCHECKED }
    }
    const r: any = await next(e)
    if (!r || r.deny !== undefined) return r
    // The command may have stored a value: it is masked from this result on.
    if (e.tool === 'Bash' && typeof e.command === 'string' && writesFile(e.command)) await startLoad($)
    if (!(await ensureKnown($))) return { deny: UNCHECKED }
    const text = typeof r.text === 'string' ? r.text : JSON.stringify(r.result ?? '')
    const maskedText = mask(text, known)
    const masked = maskDeep(r.result, known)
    if (masked === undefined && maskedText === text) return r
    // A failed call, or a hit only in the text the model reads, cannot be
    // rebuilt as a result: withhold it and pass the masked text instead.
    if (r.isError || masked === undefined) return { deny: maskedText }
    return { result: masked, ...(r.context ? { context: r.context } : {}) }
  }).catch(($: any, e: any, next: any) =>
    next.called ? { deny: 'secret-mod could not check this result for secrets, so it withheld it.' } : next(e),
  )

  on('tool.call', { tool: 'mcp__secret-mod__run' }, async ($: any, e: any) => {
    const names: string[] = Array.isArray(e.secrets) ? e.secrets.map((s: unknown) => String(s).replace(/^kilo\//, '')) : []
    const env: Record<string, string> = {}
    const masks: { name: string; values: string[] }[] = []
    for (const name of names) {
      if (!NAME.test(name)) return fail(`Bad secret name: ${name}`)
      const value = await readValue($, name)
      if (value === undefined) return fail(`No keychain item ${PREFIX}${name}. Use the ask tool first.`)
      const vars = envFor(name, value, await readAccount($, name))
      Object.assign(env, vars)
      const raw = Object.entries(vars).filter(([k]) => !k.endsWith('_ACCOUNT')).map(([, v]) => v)
      const pairs = pairValues(name, value, vars[`${envPrefix(name)}_ACCOUNT`] ?? '', 4)
      masks.push({ name, values: [...raw.flatMap(v => (v.length >= 4 ? variants(v) : [v])), ...pairs.flatMap(variants)] })
    }
    if (readsKeychain(String(e.command)))
      return fail('secret-mod: do not read the keychain inside run. Pass the name in secrets and use its env var.')
    const timeoutMs = Math.min(Math.max(Number(e.timeout_ms) || 120_000, 1_000), 600_000)
    let r
    try {
      const shell = (await where($)) === 'file' ? '/bin/bash' : '/bin/zsh'
      r = await $.process.run([shell, '-c', String(e.command)], { env, cwd: e.cwd, timeoutMs })
    } catch (err) {
      return fail(mask(mask(`The command did not finish: ${String(err)}`, masks), known))
    }
    const clip = (s: string) => (s.length > MAX_OUTPUT ? `${s.slice(0, MAX_OUTPUT)}\n[cut ${s.length - MAX_OUTPUT} chars]` : s)
    // Mask the streams alone, so a short value cannot eat the exit line.
    if (writesFile(String(e.command))) await startLoad($)
    if (!(await ensureKnown($))) return fail(UNCHECKED)
    const all = [...masks, ...known]
    const stdout = mask(r.stdout, all)
    const stderr = mask(r.stderr, all)
    const out = [`exit ${r.exitCode}`, stdout && `stdout:\n${clip(stdout)}`, stderr && `stderr:\n${clip(stderr)}`]
      .filter(Boolean)
      .join('\n')
    return r.exitCode === 0 ? text(out) : fail(out)
  }).catch(() => fail('secret-mod: the run failed before the command started.'))

  // The form is drawn inline in the band above the prompt, over other mods' bands.
  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (e.props.hasSurvey) return next(e)
    const list = await read($, pending)
    const req = list[0]
    if (!req) return next(e)
    const { Box, Text, Input, Button } = $.ui.resolve(e) as any
    const band = e.requestId
    const draft = (drafts[req.id] ??= {})
    const keys = [...(req.account ? ['account'] : []), ...req.fields]

    const submit = async () => {
      const problem = await save($, req)
      if (problem) return $.ui.toast(problem)
      const p = envPrefix(req.name)
      await finish(
        $,
        req,
        `secret-mod: Loki saved ${PREFIX}${req.name}. Use the run tool with secrets ["${req.name}"]; env ${p}${req.account ? `, ${p}_ACCOUNT` : ''}${req.fields.length > 1 ? ', ' + req.fields.map(f => `${p}_${f.toUpperCase()}`).join(', ') : ''}. Continue the task.`,
      )
    }
    const cancel = () => finish($, req, `secret-mod: Loki cancelled the form for ${PREFIX}${req.name}.`)
    const nextField = (k: string) => {
      const i = keys.indexOf(k)
      const after = keys[i + 1]
      if (after) void $.ui.focus({ requestId: band, key: after })
      else void submit()
    }

    // Other mods' bands may share this row, so the frame takes the width it is
    // given: the edges are fixed, the runs of line between them stretch.
    const span = Math.max(40, e.props.bodyColumns ?? 80)
    const labelWidth = Math.max(...keys.map(k => k.length)) + 1
    const tag = ` ${req.exists ? 'UPDATE' : 'NEW'}${list.length > 1 ? ` +${list.length - 1}` : ''} `
    const line = (ch: string) => (
      <Box flexGrow={1} width={1} height={1} overflow="hidden">
        <Text color="cyan">{ch.repeat(span)}</Text>
      </Box>
    )
    const fixed = (s: string) => (
      <Box flexShrink={0}>
        <Text color="cyan">{s}</Text>
      </Box>
    )
    const edge = (key: string, left: string, fill: string, right: string, middle?: unknown) => (
      <Box key={key} flexDirection="row">
        {fixed(left)}
        {middle}
        {line(fill)}
        {fixed(right)}
      </Box>
    )
    const row = (key: string, child: unknown) => (
      <Box key={key} flexDirection="row">
        {fixed('║ ')}
        <Box flexGrow={1} width={1}>
          {child}
        </Box>
        {fixed(' ║')}
      </Box>
    )
    const title = (
      <Box flexShrink={1} minWidth={5}>
        <Text color="cyan" wrap="truncate-end">{`[ ${req.purpose || req.name} ]`}</Text>
      </Box>
    )

    // A retro dialog in the manner of DOS and dialog(1): double frame, title in
    // the top edge, one line per field, < buttons >.
    return (
      <Box flexDirection="column" flexGrow={1} flexShrink={1}>
        {edge('top', '╔═', '═', `${tag}═╗`, title)}
        {keys.map((k, i) =>
          row(
            `row-${k}`,
            <Box flexDirection="row" flexGrow={1}>
              <Box width={labelWidth} flexShrink={0}>
                <Text bold>{k}</Text>
              </Box>
              <Text>: [</Text>
              <Box flexGrow={1} width={1} height={1} overflow="hidden">
                <Input
                  key={k}
                  value={draft[k] ?? ''}
                  placeholder={'_'.repeat(span)}
                  autoFocus={i === 0 ? true : undefined}
                  submitLabel={i < keys.length - 1 ? 'next' : 'save'}
                  onInput={(v: string) => {
                    draft[k] = v
                  }}
                  onSubmit={(v: string) => {
                    draft[k] = v
                    nextField(k)
                  }}
                />
              </Box>
              <Text>]</Text>
            </Box>,
          ),
        )}
        {edge('rule', '╟', '─', '╢')}
        {row(
          'buttons',
          <Box flexDirection="row" justifyContent="center" gap={4} flexGrow={1}>
            <Button key="save" plain variant="primary" label="< Save >" onPress={() => void submit()} />
            <Button key="cancel" plain label="< Cancel >" onPress={() => void cancel()} />
          </Box>,
        )}
        {edge('bottom', '╚', '═', '╝')}
        {await next(e)}
      </Box>
    )
  })
}
