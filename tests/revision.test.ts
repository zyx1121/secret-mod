import { describe, expect, test } from 'claude-code/testing'

// The file backend, mocked: kilo-secrets on the PATH, the encrypted file it
// reads, and a Bash tool that prints whatever the test says.
const BIN = '/home/u/secrets/bin/kilo-secrets'
const FILE = '/home/u/secrets/kilo.enc.json'

function fileBackend(on: any) {
  const state = { value: 'value-one-aaaa', mtimeMs: 1_000, dumps: 0, printed: '', gate: undefined as Promise<void> | undefined }
  on('process.run', async (_$: any, e: any) => {
    const argv: readonly string[] = e.argv
    const ok = (stdout: string) => ({ value: { exitCode: 0, stdout, stderr: '' } })
    if (argv[0] === 'uname') return ok('Linux\n')
    if (argv[0] === 'sh' && String(argv[2]).includes('SOPS_AGE_KEY')) return ok('AGE-SECRET-KEY-1TESTTESTTESTTEST\n')
    if (argv[0] === 'sh' && String(argv[2]).includes('command -v kilo-secrets')) return ok(BIN + '\n')
    if (argv[0] === 'kilo-secrets' && argv[1] === 'dump') {
      state.dumps++
      const snapshot = state.value
      const modified = String(state.mtimeMs)
      if (state.gate) await state.gate
      return ok(JSON.stringify({ modified, items: [{ name: 'kilo/api', account: 'token', comment: '', value: snapshot }] }))
    }
    return { value: { exitCode: 1, stdout: '', stderr: 'unexpected ' + argv.join(' ') } }
  })
  on('fs.stat', async (_$: any, e: any) => {
    if (e.path === BIN) return { value: { kind: 'file', size: 10, mtimeMs: 1, isLink: true, ...(e.resolve ? { realPath: BIN } : {}) } }
    if (e.path === FILE) return { value: { kind: 'file', size: 100, mtimeMs: state.mtimeMs, isLink: false, ...(e.resolve ? { realPath: FILE } : {}) } }
    return { deny: 'ENOENT' }
  })
  on('tool.call', { tool: 'Bash' }, async () => ({ result: { stdout: state.printed, stderr: '', interrupted: false } }))
  return state
}

const shown = (r: any) => JSON.stringify(r)

describe('revision', () => {
  test('a value changed in the encrypted file is masked in the next result', async ($, on) => {
    const s = fileBackend(on)
    s.printed = 'token value-one-aaaa'
    const first = await $.tool.call({ tool: 'Bash', command: 'curl -s https://api.example/me' })
    expect(shown(first)).not.toContain('value-one-aaaa')
    expect(shown(first)).toContain('[kilo/api]')

    // Another machine stores a new value; the pull timer rewrites the file.
    s.value = 'value-two-bbbb'
    s.mtimeMs = 2_000
    s.printed = 'token value-two-bbbb'
    const second = await $.tool.call({ tool: 'Bash', command: 'curl -s https://api.example/me' })
    expect(shown(second)).not.toContain('value-two-bbbb')
    expect(shown(second)).toContain('[kilo/api]')
  })

  test('a load that read the file before it changed is followed by another', async ($, on) => {
    const s = fileBackend(on)
    s.printed = 'nothing secret'
    await $.tool.call({ tool: 'Bash', command: 'ls' })

    // A first change starts a load that reads the old value and then stalls.
    let release = () => {}
    s.gate = new Promise<void>(r => (release = r))
    s.mtimeMs = 2_000
    const during = $.tool.call({ tool: 'Bash', command: 'ls' })
    // Wait until that load is inside the dump.
    const tick = () => new Promise(r => (globalThis as any).setTimeout(r, 5))
    for (let i = 0; i < 200 && s.dumps < 2; i++) await tick()
    expect(s.dumps).toBe(2)

    // The value changes while that load runs; the next result prints it.
    s.value = 'value-two-bbbb'
    s.mtimeMs = 3_000
    s.printed = 'token value-two-bbbb'
    s.gate = undefined
    const after = $.tool.call({ tool: 'Bash', command: 'curl -s https://api.example/me' })
    release()
    await during
    const r = await after
    expect(shown(r)).not.toContain('value-two-bbbb')
    expect(shown(r)).toContain('[kilo/api]')
  })

  test('an unchanged file is not decrypted again on every result', async ($, on) => {
    const s = fileBackend(on)
    s.printed = 'nothing secret'
    await $.tool.call({ tool: 'Bash', command: 'ls' })
    await $.tool.call({ tool: 'Bash', command: 'ls' })
    await $.tool.call({ tool: 'Bash', command: 'ls' })
    expect(s.dumps).toBe(1)
  })
})
