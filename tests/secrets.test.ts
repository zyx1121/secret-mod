import { describe, expect, test } from 'claude-code/testing'

import { bashDenied, envFor, envPrefix, globalValues, keychainAttr, mask, maskDeep, pairValues, parseDump, parseItems, parseMeta, readsKeychain, scriptsDenied, scriptText, toHex, uncommented, variants, writesFile } from '../hooks/secrets'

describe('secrets', () => {
  test('names map to env vars', async () => {
    expect(envPrefix('nycu-portal')).toBe('NYCU_PORTAL')
    expect(envFor('demo', 's3cret', 'me@x.tw')).toEqual({ DEMO: 's3cret', DEMO_ACCOUNT: 'me@x.tw' })
  })

  test('a multi-field value adds one var per field', async () => {
    const env = envFor('smtp', JSON.stringify({ user: 'u1', password: 'pw-123' }), 'token')
    expect(env.SMTP_USER).toBe('u1')
    expect(env.SMTP_PASSWORD).toBe('pw-123')
  })

  test('non-secret fields stay out of the global set', async () => {
    const v = globalValues('db', JSON.stringify({ host: 'db.internal.example', password: 'pw-1234567' }))
    expect(v).toContain('pw-1234567')
    expect(v).not.toContain('db.internal.example')
    expect(envFor('db', JSON.stringify({ host: 'db.internal.example' }), '').DB_HOST).toBe('db.internal.example')
  })

  test('url and endpoint fields stay in the global set', async () => {
    const url = 'postgres://app:pw-1234567@db/x'
    const endpoint = 'https://hooks.example.com/T000/B000/tok3n'
    const v = globalValues('db', JSON.stringify({ url, endpoint, host: 'db.internal.example' }))
    expect(v).toContain(url)
    expect(v).toContain(endpoint)
    expect(v).not.toContain('db.internal.example')
  })

  test('values in output are masked at any length', async () => {
    const out = mask('token=s3cret-value id=abc s3cret-value', [{ name: 'demo', values: ['s3cret-value', 'abc'] }])
    expect(out).toBe('token=[kilo/demo] id=[kilo/demo] [kilo/demo]')
  })

  test('tokens are masked by shape when no item holds them', async () => {
    const sk = 'sk_' + '0123456789abcdef'.repeat(3)
    expect(mask(`OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer ${sk}\nNAS_PORT=8080`, []))
      .toBe('OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer [token]\nNAS_PORT=8080')
    expect(mask(`./.env: line 13: ${sk}: command not found`, [])).toBe('./.env: line 13: [token]: command not found')
    expect(mask('Authorization=Bearer%20abcdefghijklmnopqrstuvwxyz', [])).toBe('Authorization=Bearer%20[token]')
    expect(mask('GH=ghp_' + 'A'.repeat(36), [])).toBe('GH=[token]')
    expect(mask('task_id=sk_short Bearer realm', [])).toBe('task_id=sk_short Bearer realm')
    expect(maskDeep({ stdout: `x ${sk}` }, [])).toEqual({ stdout: 'x [token]' })
  })

  test('the keychain value is hex of its UTF-8 bytes', async () => {
    expect(toHex('é"')).toBe('c3a922')
  })

  test('keychain attributes read as text or hex', async () => {
    expect(keychainAttr('    "acct"<blob>="token"', 'acct')).toBe('token')
    expect(keychainAttr('    "icmt"<blob>=0x4F4BEFBC9B  "OK\\357\\274\\233"', 'icmt')).toBe('OK；')
    expect(keychainAttr('    "icmt"<blob>=<NULL>', 'icmt')).toBe('')
  })

  test('the keychain listing carries the account used for pair masks', async () => {
    const dump = [
      'keychain: "/Users/u/Library/Keychains/login.keychain-db"',
      'version: 512',
      'class: "genp"',
      'attributes:',
      '    "acct"<blob>="me@x.tw"',
      '    "icmt"<blob>=<NULL>',
      '    "mdat"<timedate>=0x32303236313132373030303030305A00  "20261127000000Z\\000"',
      '    "svce"<blob>="kilo/api"',
      'keychain: "/Users/u/Library/Keychains/login.keychain-db"',
      'class: "genp"',
      'attributes:',
      '    "acct"<blob>="other"',
      '    "svce"<blob>="unrelated"',
      '',
    ].join('\n')
    const items = parseItems(dump)
    expect(items.length).toBe(1)
    expect(items[0]!.name).toBe('api')
    expect(items[0]!.account).toBe('me@x.tw')
    expect(items[0]!.modified).toBe('20261127000000Z')
  })

  test('variants cover base64, URL and hex', async () => {
    const v = variants('p@ss/word+1')
    expect(v).toContain('p@ss/word+1')
    expect(v).toContain(btoa('p@ss/word+1').replace(/=+$/, ''))
    expect(v).toContain(btoa('p@ss/word+1\n').replace(/=+$/, ''))
    expect(v).toContain(encodeURIComponent('p@ss/word+1'))
    expect(v).toContain(toHex('p@ss/word+1'))
  })

  test('base64 of user:token is masked', async () => {
    const vals = pairValues('api', 'tok-123456789', 'alice', 8).flatMap(variants)
    const s = [{ name: 'api', values: vals }]
    const b = btoa('alice:tok-123456789')
    for (const enc of [b.replace(/=+$/, ''), btoa('alice:tok-123456789\n').replace(/=+$/, ''), b.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')]) {
      expect(mask(`Authorization: Basic ${enc}`, s)).toBe('Authorization: Basic [kilo/api]')
      expect(maskDeep({ out: enc }, s)).toEqual({ out: '[kilo/api]' })
    }
  })

  test('pairs of multi-field secrets use secret fields only', async () => {
    const v = JSON.stringify({ host: 'db.internal.example', key: 'k-1234567', secret: 's-1234567' })
    const p = pairValues('db', v, '', 8)
    expect(p).toContain('k-1234567:s-1234567')
    expect(p).toContain('s-1234567:k-1234567')
    expect(p.some(x => x.includes('db.internal.example'))).toBe(false)
  })

  test('maskDeep masks nested strings and reports no match', async () => {
    const s = [{ name: 'demo', values: ['s3cret-value'] }]
    expect(maskDeep({ stdout: 'x s3cret-value', n: 1, a: ['s3cret-value'] }, s)).toEqual({ stdout: 'x [kilo/demo]', n: 1, a: ['[kilo/demo]'] })
    expect(maskDeep({ stdout: 'clean' }, s)).toBe(undefined)
  })

  test('commands that print keychain values are caught', async () => {
    for (const c of [
      'security find-generic-password -s kilo/x -w',
      'TOKEN=$(security find-generic-password -s kilo/x -w) curl -H "a: $TOKEN" x',
      'cd /tmp && /usr/bin/security find-internet-password -gs host',
      'security dump-keychain -d login.keychain',
      'echo "find-generic-password -s kilo/x -w" | security -i',
      'security export -k login.keychain',
      '/usr/bin/"security" find-generic-password -s kilo/x -w',
      "security find-generic-password -s kilo/x '-w'",
      'bash -c "security find-generic-password -s kilo/x -w"',
      'security -v -i',
      'X="$(security find-generic-password -s kilo/x -w)"; echo $X',
      'sudo security find-generic-password -s kilo/x -gw',
      'env -i /usr/bin/security find-generic-password -s x -w',
      "$'security' find-generic-password -s x -w",
      'S=security; $S find-generic-password -s x -w',
      'sudo -u me security find-generic-password -s x -w',
      'eval "security find-generic-password -s x -w"',
      'sh <<EOF\nsecurity find-generic-password -w -s kilo/x\nEOF',
      'bash <<-"EOF"\nsecurity find-generic-password -w -s kilo/x\nEOF',
      'sudo env FOO=1 zsh <<EOF\nsecurity find-generic-password -w -s kilo/x\nEOF',
      'sh <<A\nsh <<B\nsecurity export\nB\nA',
      'sh <<EOF\nsecurity find-generic-password -w -s kilo/x',
    ]) expect(readsKeychain(c)).toBe(true)
    for (const c of [
      'security find-generic-password -s kilo/x',
      'security dump-keychain | grep svce',
      'security add-generic-password -U -s kilo/x -a me -w',
      'git log --grep security',
      'git commit -m "Fix security export bug"',
      'gh pr edit 3 --body "agents ran security find-generic-password -w in Bash"',
      'security find-generic-password -s kilo/export-key',
      'cat <<EOF\nsecurity find-generic-password -w -s kilo/x\nEOF',
      'sh <<EOF\necho hello\nEOF',
      'git commit -F- <<EOF\nmention find-generic-password and -w in a message\nEOF',
    ]) expect(readsKeychain(c)).toBe(false)
  })

  test('the file backend lists items from kilo-secrets meta', async () => {
    const out = JSON.stringify({ modified: '2026-12-02T06:04:16Z', items: [
      { name: 'kilo/zeta', account: 'token', comment: 'z' },
      { name: 'kilo/alpha', account: 'me@x.tw', comment: 'a' },
      { name: 'other/skip', account: '', comment: '' },
    ] })
    expect(parseMeta(out)).toEqual([
      { name: 'alpha', account: 'me@x.tw', comment: 'a', modified: '2026-12-02T06:04:16Z' },
      { name: 'zeta', account: 'token', comment: 'z', modified: '2026-12-02T06:04:16Z' },
    ])
  })

  test('the file backend reads every value from one dump', async () => {
    const out = JSON.stringify({ items: [{ name: 'kilo/demo', account: 'me', value: 's3cret-value' }, { name: 'other/x', account: '', value: 'no' }] })
    expect(parseDump(out)).toEqual([{ name: 'demo', account: 'me', value: 's3cret-value' }])
  })

  test('a line that writes the file is known, so the masks are read again', async () => {
    for (const c of ['kilo-secrets set demo', 'curl -s https://x | kilo-secrets set demo --raw', 'kilo-"secrets" sync', 'cd /tmp && ~/.local/bin/kilo-secrets sync'])
      expect(writesFile(c)).toBe(true)
    for (const c of ['kilo-secrets list', 'kilo-secrets meta', 'git commit -m "kilo-secrets set is allowed"', 'echo set sync'])
      expect(writesFile(c)).toBe(false)
  })

  test('a broken backend reply throws instead of reading as an empty store', async () => {
    const bad = (f: () => unknown) => {
      let threw = false
      try {
        f()
      } catch {
        threw = true
      }
      expect(threw).toBe(true)
    }
    bad(() => parseMeta('{}'))
    bad(() => parseMeta('not json'))
    bad(() => parseDump('{}'))
    bad(() => parseDump(JSON.stringify({ items: [{ name: 'kilo/demo' }] })))
    bad(() => parseDump(JSON.stringify({ items: [{ name: 'kilo/demo', value: 5 }] })))
    bad(() => parseDump(JSON.stringify({ items: [{ name: 'kilo/demo', value: 'v' }] })))
  })

  test('meta carries the field names of a multi-field secret', async () => {
    const out = JSON.stringify({ modified: 'r1', items: [{ name: 'kilo/smtp', account: 'token', comment: '', fields: ['user', 'password'] }] })
    expect(parseMeta(out)[0]!.fields).toEqual(['user', 'password'])
  })

  test('a value is masked in the JSON escaping of Go programs', async () => {
    expect(variants('tok&en<long>1')).toContain('tok\\u0026en\\u003clong\\u003e1')
  })

  test('programs that run a command cannot start the file backend', async () => {
    expect([
      "git -c alias.x='!sops -d f' x",
      "git -c core.pager='sops -d f' log",
      "git rebase -x 'sops -d f' HEAD~1",
      "git rebase --exec='sops -d f' HEAD~1",
      "git rebase --exec 'kilo-secrets get demo' HEAD~1",
      'git bisect run sops -d f',
      "git submodule foreach 'sops -d f'",
      "git difftool --extcmd='sops -d' HEAD",
      "git filter-branch --tree-filter 'sops -d f' HEAD",
      "GIT_EDITOR='sops -d f' git commit",
      "GIT_SEQUENCE_EDITOR='kilo-secrets get demo' git rebase -i HEAD~1",
      'docker run --rm img sops -d f',
      'docker run -it -v ~/.local/share/kilo-secrets:/s img sops -d /s/kilo.enc.json',
      'docker exec c kilo-secrets get demo',
      'podman run img age -d -i k f.age',
      "docker exec c sh -c 'sops -d f'",
      "git config alias.x '!sops -d f'",
      "git -C repo rebase -x'sops -d f' HEAD~1",
      "git -c alias.k='!security find-generic-password -s kilo/demo -w' k",
      "env GIT_PAGER='kilo-secrets dump' git log",
      "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sops -d f'; git x | rev",
      "export V='!sops -d f'; git --config-env=alias.x=V x",
      'GIT_CONFIG_COUNT=1; export GIT_CONFIG_COUNT',
      'declare -x GIT_CONFIG_PARAMETERS=x',
      'GIT_CONFIG_KEY_0=alias.x make',
      "V='!sops -d f' git --config-env=alias.x=V x",
      'docker run --entrypoint sops img -d f',
      'docker run --entrypoint=kilo-secrets img dump',
      // A git subcommand named after an Object.prototype key must not throw.
      'git constructor; sops -d f',
      'git toString && kilo-secrets get demo',
      // git appends the words after a `!` alias to it.
      "git -c 'alias.x=!sops' x -d f",
      "git -c alias.X='!kilo-secrets' x get demo",
      "V='!sops' git --config-env=alias.x=V x -d f",
      "V='!sops' git --config-env alias.x=V x --decrypt f",
      // The container command is judged as a command, flags and all.
      'docker run img env -i sops -d f',
      'docker run --rm -e A=1 -v /a:/b img env -i sops -d f',
      'docker run --unknown-flag img sops -d f',
      'docker exec -it c env -i kilo-secrets get demo',
      'docker run --entrypoint sh img -c "sops -d f"',
      // foreach keeps the flags of the command it runs.
      'git submodule foreach age -d -i k f',
      'git submodule foreach --quiet age -d -i k f',
      'git submodule --quiet foreach --recursive age -d -i k f',
      // git accepts an unambiguous prefix of a long option.
      "git rebase --exe='sops -d f' HEAD~1",
      "git rebase --exe 'sops -d f' HEAD~1",
      "git difftool --extc='sops -d' HEAD",
    ].filter(c => !readsKeychain(c))).toEqual([])
    expect([
      'git commit -m "sops -d is blocked"',
      'git log -x',
      'git cherry-pick -x abc123',
      'git bisect run make test',
      "git -c user.name='A B' commit -m x",
      "git rebase -x 'bun test' HEAD~2",
      'docker run --name age -d nginx',
      'docker run --rm img sops --version',
      'docker logs sops',
      'docker ps',
      'git config user.name "A B"',
      'git -C repo status',
      'git constructor',
      "git -c alias.st='!git status' st -sb",
      "git -c alias.x='!sops' y -d f",
      'docker run --rm alpine grep sops README.md',
      'docker run -it --name age -e K=sops img echo hi',
      'docker exec c git log --grep sops',
      'docker run --dns-search example.org alpine grep sops README.md',
      'git submodule foreach --recursive git status -sb',
      "git rebase --exe 'bun test' HEAD~2",
    ].filter(c => readsKeychain(c))).toEqual([])
  })

  test('commands that read the file backend are caught', async () => {
    for (const c of [
      'kilo-secrets get kilo/demo',
      'kilo-secrets dump',
      'kilo-secrets restore',
      'GIT_SSH_COMMAND="kilo-secrets dump" kilo-secrets sync',
      'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=x kilo-secrets set demo',
      'PYTHONINSPECT=1 kilo-secrets sync',
      'script -qec "PYTHONINSPECT=1 kilo-secrets sync" /dev/null',
      'env SOPS_AGE_RECIPIENTS=age1x kilo-secrets set demo',
      'timeout 5 kilo-secrets sync',
      'PYTHONINSPECT=1 script -qec "kilo-secrets sync" /dev/null',
      'env PYTHONINSPECT=1 script -qec "kilo-secrets sync" /dev/null',
      'GIT_SSH_COMMAND="x" bash -c "kilo-secrets sync"',
      'GIT_SSH_COMMAND="x" sh <<EOF\nkilo-secrets sync\nEOF',
      'bash -c "kilo-secrets sync"',
      'export PYTHONINSPECT=1; printf x | script -qec "kilo-secrets sync" /dev/null',
      '(export GIT_SSH_COMMAND=x; kilo-secrets sync)',
      'docker run -e GIT_SSH_COMMAND=x img kilo-secrets sync',
      'export GIT_SSH_COMMAND="x"; kilo-secrets sync',
      'export PYTHONINSPECT=1; kilo-secrets sync',
      'declare -x SOPS_AGE_RECIPIENTS=age1x; kilo-secrets set demo',
      'export PATH=/tmp/x:$PATH && kilo-secrets sync',
      'kilo-secrets set demo --comment "$(kilo-secrets get kilo/other)"',
      'kilo-secrets sync; kilo-secrets get kilo/demo',
      '~/.local/bin/kilo-secrets get demo account',
      'x=$(kilo-secrets get kilo/demo)',
      'env FOO=1 kilo-secrets dump',
      'sops decrypt kilo.enc.json',
      'sops -d --extract \'["kilo/demo"]["value"]\' kilo.enc.json',
      'sops -d=1 kilo.enc.json',
      'sops --decrypt=true kilo.enc.json',
      'sops kilo.enc.json',
      'EDITOR=cat sops kilo.enc.json',
      'sops exec-env kilo.enc.json env',
      'sops edit kilo.enc.json',
      'sudo -u root sops kilo.enc.json',
      'timeout 5 sops -d kilo.enc.json',
      'age -d -i key.txt file.age',
      'age --decrypt file.age',
      'rage -d file.age',
      'cat ~/.config/sops/age/keys.txt',
      'cat ~/.config/sops/age/*.txt',
      'grep . ~/.config/sops/age/keys.txt',
      'bash -c "kilo-secrets get kilo/demo"',
      'if sops -d f; then echo ok; fi',
      'chmod 644 ~/.config/sops/age/keys.txt',
      'stdbuf -oL sops -d f',
      'setsid sops -d f',
      'flock /tmp/l sops -d f',
      'find . -name kilo.enc.json -exec sops -d {} ;',
      'watch -n1 sops -d f',
      'env -S "sops -d f"',
      'script -qc "sops -d f" /dev/null',
      'ionice -c3 kilo-secrets dump',
      'chronic kilo-secrets dump',
      'taskset 1 sops -d f',
      'strace -o /dev/null sops -d f',
      'git diff --no-index /dev/null ~/.config/sops/age/keys.txt',
    ]) expect(readsKeychain(c)).toBe(true)
    for (const c of [
      'rg sops hooks/',
      'git grep sops',
      'cd ~/.local/share/kilo-secrets',
      'kilo-secrets list',
      'kilo-secrets meta',
      'kilo-secrets sync',
      'kilo-secrets set kilo/demo --account me < /dev/null',
      '~/.local/share/kilo-secrets/bin/kilo-secrets set demo --raw',
      'curl -s https://api.example.com/token | kilo-secrets set demo',
      'TOKEN=$(curl -s https://api.example.com/token); printf %s "$TOKEN" | kilo-secrets set demo',
      'cat "$HOME/token" | kilo-secrets set demo --comment "from ${XDG_RUNTIME_DIR}"',
      'kilo-secrets',
      'sops updatekeys kilo.enc.json',
      'sops encrypt --in-place new.json',
      'sops --version',
      'git commit -m "kilo-secrets get is blocked"',
      'git commit -m "document SOPS_AGE_KEY_FILE"',
      'git commit -m "sops -d is blocked"',
      'git grep -n SOPS_AGE_KEY_FILE',
      'git grep -e kilo-secrets -e get',
      'rg SOPS_AGE_KEY hooks/',
      'ls -l ~/.config/sops/age/keys.txt',
      'docker run --name age -d nginx',
      'find age -maxdepth 1',
      'git -C ~/.local/share/kilo-secrets restore f',
      'age-keygen -y ~/.config/sops/age/keys.txt',
    ]) expect(readsKeychain(c)).toBe(false)
  })

  test('git short option clusters, alias chains, container entrypoints and health checks are judged', async () => {
    const nest = (wrap: string, n: number) => Array.from({ length: n }).reduce<string>(c => `${wrap} ${c}`, 'sops -d f')
    for (const c of [
      "git rebase -ix 'sops -d f' HEAD~1",
      "git rebase -i -x 'sops -d f' HEAD~1",
      "git rebase -ix'sops -d f' HEAD~1",
      "git difftool -yx 'sops -d f'",
      "git -c alias.a=b -c 'alias.b=!sops' a -d f",
      "git -c alias.a=b -c alias.b=c -c 'alias.c=!sops -d f' a",
      "git -c alias.a='rebase -x' a 'sops -d f'",
      `podman run --entrypoint '["sops","-d","f"]' img`,
      `docker run --entrypoint='["kilo-secrets","get","x"]' img`,
      "docker run --health-cmd 'sops -d f' img",
      "docker run --health-cmd='sops -d f' img",
      "podman create --health-cmd 'kilo-secrets get x' img",
      "docker run --health-timeout 5s --health-cmd='sops -d f' img",
      "docker run --health-start-period=5s --health-retries 3 --health-cmd='sops -d f' img",
      "docker run --health-start-interval 1s --health-cmd 'sops -d f' img",
      `podman run --health-cmd='["sops","-d","f"]' img`,
      `podman run --health-cmd '["kilo-secrets","get","x"]' img`,
      "podman run --health-startup-cmd 'sops -d f' img",
      "podman run --health-startup-cmd='sops -d f' img",
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh' git x -c 'sops -d f'",
      "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=alias.a GIT_CONFIG_VALUE_0=b GIT_CONFIG_KEY_1=alias.b GIT_CONFIG_VALUE_1='!sops' git a -d f",
      "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_1=alias.x GIT_CONFIG_VALUE_1='!sh' GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=log git x -c 'sops -d f'",
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh' GIT_CONFIG_KEY_5=alias.x GIT_CONFIG_VALUE_5=log git x -c 'sops -d f'",
      "GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh' GIT_CONFIG_KEY_1=alias.x GIT_CONFIG_VALUE_1=log git x -c 'sops -d f'",
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh' GIT_CONFIG_KEY_00=alias.x GIT_CONFIG_VALUE_00=log git x -c 'sops -d f'",
      `GIT_CONFIG_PARAMETERS="'alias.x'='!sops -d f'" git x`,
      `podman run --arch amd64 --entrypoint '["sops","-d","f"]' img`,
      `docker run --annotation a=b --entrypoint '["sops","-d","f"]' img`,
      nest('git bisect run', 5),
      nest('git bisect run', 8),
      nest('docker run img', 6),
    ]) expect(readsKeychain(c)).toBe(true)
    for (const c of [
      'git rebase -i HEAD~3',
      'git rebase -X theirs main',
      'git -c alias.a=b -c alias.b=log a',
      'git -c alias.l=log l --oneline',
      "docker run --health-cmd 'curl -f localhost' img",
      "docker run --health-timeout 5s --health-cmd='curl -f localhost' img",
      `podman run --health-cmd '["curl","-f","localhost"]' img`,
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.l GIT_CONFIG_VALUE_0=log git l --oneline",
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.l GIT_CONFIG_VALUE_0=log GIT_CONFIG_KEY_1=alias.l GIT_CONFIG_VALUE_1='!sh' git l",
      `podman run --arch amd64 --entrypoint '["/bin/echo","hi"]' img`,
      `podman run --entrypoint '["/bin/echo","hi"]' img`,
      'grep -rn GIT_CONFIG_COUNT docs',
      'git log --grep GIT_CONFIG_COUNT',
      'docker run --entrypoint /bin/sh img -c true',
    ]) expect(readsKeychain(c)).toBe(false)
  })

  test('a guard that throws denies the command', async () => {
    expect(bashDenied('ls', () => { throw new Error('boom') })).toBe(true)
    expect(bashDenied('ls')).toBe(false)
    expect(bashDenied('sops -d f')).toBe(true)
  })

  test('script files a command runs are judged by their text', async () => {
    const disk: Record<string, string | false | null> = {
      'dump.sh': 'sops -d kilo.enc.json\n',
      './dump.sh': 'sops -d kilo.enc.json\n',
      'get.sh': 'kilo-secrets get gitlab\n',
      'outer.sh': 'bash ./inner.sh\n',
      './inner.sh': 'security find-generic-password -s kilo/x -w\n',
      'build.sh': 'set -e\necho building\nkilo-secrets list\n',
      './build.sh': 'set -e\necho building\nkilo-secrets list\n',
      'scripts/test': 'sops encrypt -i x.json\n',
      '/usr/bin/tool': false,
      '/abs/ok.sh': 'echo ok\n',
      'notes.txt': 'not a script\n',
      'big.sh': null,
      './node_modules/.bin/tsc': '#!/usr/bin/env node\nrequire("../lib/tsc.js")\n',
      './tool.py': '#!/usr/bin/python3\nimport os\nos.system("x/y")\n',
      './plain': 'sops -d kilo.enc.json\n',
      './bashy': '#!/usr/bin/env bash\nsops -d kilo.enc.json\n',
    }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*]/.test(p) ? null : undefined)
    for (const c of [
      'bash dump.sh',
      'sh -e dump.sh',
      'bash -o pipefail dump.sh',
      './dump.sh',
      'source get.sh',
      '. get.sh',
      'env -i bash dump.sh',
      'bash outer.sh',
      'bash < dump.sh',
      'sh <dump.sh',
      'cat dump.sh | bash',
      'echo ok && bash -c "bash dump.sh"',
      'zsh --rcfile get.sh',
      'bash -x -- dump.sh',
      './plain',
      './bashy',
    ]) expect(await scriptsDenied(c, read)).toBe('reads')
    for (const c of [
      'bash missing.sh',
      './missing',
      'bash $DIR/run.sh',
      'bash ~x/run.sh',
      'echo "sops -d f" > build.sh; bash build.sh',
      'cp evil build.sh && ./build.sh',
      'cd sub && bash build.sh',
      'cd /tmp; ./build.sh',
      'cat big.sh | sh',
      'cat $F | sh',
      'echo "sops -d f" > fresh; bash < fresh',
    ]) expect(await scriptsDenied(c, read)).toBe('unchecked')
    for (const c of [
      'bash build.sh',
      './build.sh 2>&1 | tail -5',
      'scripts/test',
      '/usr/bin/tool --flag',
      'bash -c "echo hi"',
      'echo hi | sh',
      'cat notes.txt | grep x',
      'ls dump.sh',
      'git status',
      './bin/kilo-secrets list',
      './node_modules/.bin/tsc -p .',
      './tool.py',
      'bash -s -- test < /dev/null',
      'bash < /dev/null',
      'printf true | sh',
      'cd sub && bash /abs/ok.sh 2>/dev/null || true',
      'bash build.sh && cd /tmp',
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
  })

  test('inside a script file a path the guard cannot resolve is skipped', async () => {
    const disk: Record<string, string | null> = {
      './configure': 'srcdir=`dirname "$0"`\n. "$srcdir/config.sub"\nbash ./missing-helper.sh\nexec $CONFIG_SHELL "$0"\n',
      './gradlew': 'APP_HOME=$(cd "${0%/*}" && pwd -P)\nexec "$JAVACMD" -classpath "$APP_HOME/lib/*.jar" "$@"\n',
      '/abs/gradlew': 'APP_HOME=$(cd "${0%/*}" && pwd -P)\nexec "$JAVACMD" "$@"\n',
      './scripts/test.sh': 'DIR="$(cd "$(dirname "$0")" && pwd)"\nsource "$DIR/lib.sh"\ncd sub && bash dump.sh\n',
      './regen.sh': 'cp tpl.sh helper.sh\nbash helper.sh\n',
      'helper.sh': 'echo hi\n',
      'dump.sh': 'sops -d kilo.enc.json\n',
      '/abs/outer.sh': 'bash dump.sh\n',
      '/abs/direct.sh': 'echo start\nbash dump.sh\n',
      '/abs/big.sh': 'bash big.sh\n',
      'big.sh': null,
      '/abs/pipe.sh': 'cat "$F" | sh\n',
      '/abs/a.sh': 'bash /abs/c.sh\n',
      '/abs/c.sh': 'cp tpl.sh helper.sh\n',
      './self': "printf '' | sh\necho self done\n",
      'self': "printf '' | sh\necho self done\n",
      // From an autoconf configure: the backquote in the comment nests past the limit.
      './deep.sh': [
        "# There might be people who depend on the old broken behavior: `$host'",
        'See \\`config.log\' for more details" "$LINENO" 5; }',
        '{ { $as_echo "$as_me:${as_lineno-$LINENO}: error: in \\`$ac_pwd\':" >&5',
        '$as_echo "$as_me: error: in \\`$ac_pwd\':" >&2;}',
        'as_fn_error 77 "C compiler cannot create executables',
        'See \\`config.log\' for more details" "$LINENO" 5; }',
        'eval ac_try_echo="\\"\\$as_me:${as_lineno-$LINENO}: $ac_try_echo\\""',
        '  (eval "$ac_link") 2>&5',
      ].join('\n'),
      './words.sh': `printf '' | sh\necho ${Array.from({ length: 100 }, (_, i) => `w${i}`).join(' ')}\n`,
    }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*]/.test(p) ? null : undefined)
    for (const c of [
      './configure --prefix=/usr',
      './gradlew build',
      '/abs/gradlew build',
      './scripts/test.sh',
      './regen.sh',
      'cd sub && bash /abs/outer.sh',
      'bash /abs/pipe.sh',
      './self',
      './deep.sh',
      './words.sh',
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
    // What a script names literally is still judged, and an unreadable file denied.
    expect(await scriptsDenied('bash /abs/direct.sh', read)).toBe('reads')
    expect(await scriptsDenied('bash /abs/big.sh', read)).toBe('unchecked')
    // A nested script that names a file the line runs may rewrite it first.
    expect(await scriptsDenied('bash /abs/a.sh; bash helper.sh', read)).toBe('unchecked')
    // The line itself stays fail-closed.
    expect(await scriptsDenied('bash $DIR/x.sh', read)).toBe('unchecked')
    expect(await scriptsDenied('cd sub && bash dump.sh', read)).toBe('unchecked')
  })

  test('a NUL byte does not hide a script', async () => {
    expect(scriptText('sops -d kilo.enc.json\n\0')).toBe('sops -d kilo.enc.json\n')
    expect(scriptText('echo a\0b\n')).toBe('echo ab\n')
    expect(scriptText('\0\nsops -d kilo.enc.json')).toBe('\nsops -d kilo.enc.json')
    expect(scriptText('\uFFFD\uFFFD\uFFFD\uFFFD\x07\0\0\x01')).toBe(false)
    expect(scriptText('\x7fELF\x02\x01\x01')).toBe(false)
    expect(scriptText('\xcf\xfa\xed\xfe')).toBe(false)
    expect(scriptText('echo ok\n')).toBe('echo ok\n')
    const disk: Record<string, string> = {
      'nul.sh': 'sops -d kilo.enc.json\n\0', './nul.sh': 'sops -d kilo.enc.json\n\0',
      'n2.sh': '\0\nsops -d kilo.enc.json', './n2.sh': '\0\nsops -d kilo.enc.json',
    }
    const read = async (p: string) => (p in disk ? scriptText(disk[p]!) : undefined)
    for (const c of [
      'bash nul.sh', './nul.sh', 'source nul.sh', 'cat nul.sh | sh',
      'sh n2.sh', 'bash n2.sh', 'source n2.sh', '. n2.sh', './n2.sh', 'cat n2.sh | bash', 'sh < n2.sh',
    ]) expect(await scriptsDenied(c, read)).toBe('reads')
  })

  test('a compound command or a program that runs a command does not hide a script', async () => {
    const disk: Record<string, string> = { 'dump.sh': 'sops -d kilo.enc.json\n', './dump.sh': 'sops -d kilo.enc.json\n', './ok.sh': 'echo ok\n', '/abs/dump.sh': 'sops -d kilo.enc.json\n' }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of [
      'if true; then bash dump.sh; fi',
      'if bash dump.sh; then echo x; fi',
      'if false; then :; elif true; then bash dump.sh; fi',
      'if false; then :; else bash dump.sh; fi',
      'for i in 1; do bash dump.sh; done',
      'while true; do bash dump.sh; done',
      'until false; do bash dump.sh; done',
      '{ bash dump.sh; }',
      '! bash dump.sh',
      'f() { bash dump.sh; }; f',
      'function f { bash dump.sh; }; f',
      'git bisect run ./dump.sh',
      'git bisect run sh -c "bash dump.sh"',
      'git submodule foreach /abs/dump.sh',
      'find . -exec bash dump.sh \\;',
      'find . -ok bash dump.sh \\;',
      'find . -execdir bash /abs/dump.sh \\;',
      'watch bash dump.sh',
      'watch -n 5 "bash dump.sh"',
    ]) expect(await scriptsDenied(c, read)).toBe('reads')
    for (const c of [
      '{ cd sub && bash dump.sh; }',
      'if cd sub; then bash dump.sh; fi',
      'git submodule foreach ./dump.sh',
      'find . -execdir bash dump.sh \\;',
      'cd sub && git bisect run ./dump.sh',
    ]) expect(await scriptsDenied(c, read)).toBe('unchecked')
    for (const c of [
      'for i in 1 2; do echo $i; done',
      'if true; then ./ok.sh; fi',
      'git bisect run ./ok.sh',
      'find . -name x -exec grep -l y {} +',
      'watch -n 1 ls',
      "watch -x echo 'hello; ./missing'",
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
    expect(await scriptsDenied('watch -x bash dump.sh', read)).toBe('reads')
  })

  test('remote and data text is not checked against local files', async () => {
    const read = async () => undefined
    for (const c of [
      'ssh host "/usr/local/bin/backup.sh --full"',
      'ssh deploy@10.0.0.5 "cd /srv/app && ./deploy.sh"',
      'git config remote.origin.url https://example.com/repo.git',
      'git -c http.proxy=http://proxy:8080 fetch',
      'npm run build -- --out "dist/a b"',
      'docker run img sh -c "./entry.sh --x"',
      'docker run --health-cmd "/bin/check.sh --quick" img',
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
    // What a local shell runs is still read, and the text rules still apply.
    expect(await scriptsDenied('bash -c "./deploy.sh"', read)).toBe('unchecked')
    expect(await scriptsDenied('git -c alias.x="!./deploy.sh" x', read)).toBe('unchecked')
    expect(await scriptsDenied('ssh host "sops -d kilo.enc.json"', read)).toBe('reads')
    expect(await scriptsDenied('git -c core.pager="sops -d f" log', read)).toBe('reads')
  })

  test('file text handed to a shell through a substitution or xargs is judged', async () => {
    const disk: Record<string, string> = { 'dump.sh': 'sops -d kilo.enc.json\n', 'names.txt': 'a.txt\nb.txt\n' }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of [
      'eval "$(cat dump.sh)"',
      'eval "$(< dump.sh)"',
      'eval "$(<dump.sh)"',
      'eval $(cat dump.sh)',
      'bash -c "$(cat dump.sh)"',
      'bash -c $(cat dump.sh)',
      'sh -c "`cat dump.sh`"',
      'cat dump.sh | xargs -0 bash -c',
      'xargs -a dump.sh -I{} sh -c {}',
      'xargs -a dump.sh -I % sh -c %',
      'xargs --arg-file=dump.sh sh -c',
    ]) expect(await scriptsDenied(c, read)).toBe('reads')
    // A substitution after a `cd` may read another file.
    expect(await scriptsDenied('cd sub && eval "$(cat dump.sh)"', read)).toBe('unchecked')
    for (const c of [
      'eval "$(ssh-agent -s)"',
      'eval $(ssh-agent)',
      'bash -c "echo $(cat names.txt)"',
      'xargs -a names.txt -I{} sh -c "wc -l {}"',
      'cat names.txt | xargs -I{} bash -c "echo {}"',
      'ls | xargs wc -l',
      'docker run img sh -c "$(cat dump.sh)"',
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
  })

  test('a name in a comment is not a rewrite', async () => {
    expect(uncommented('echo a # main.sh\n# main.sh too\necho "#x" \'#y\' a#b ${#v} $\'\\\'#\' \\#z\n')).toBe('echo a \n\necho "#x" \'#y\' a#b ${#v} $\'\\\'#\' \\#z\n')
    const disk: Record<string, string | null> = {
      'main.sh': '. ./lib.sh\necho main\n',
      '/abs/main.sh': '. ./lib.sh\necho main\n',
      './lib.sh': '# helpers for main.sh\nf() { :; }\n',
      '~/.bashrc': 'if [ -f /usr/share/bash-completion/bash_completion ]; then\n  . /usr/share/bash-completion/bash_completion\nfi\n',
      // bash_completion names a data file next to a shell on stdin; that file
      // names one the guard cannot read.
      '/usr/share/bash-completion/bash_completion': '# your .bashrc:\nsed -e x /etc/fstab | sh -c ":"\nprintf "" | sh\n',
      '/etc/fstab': '/swapfile none swap sw 0 0\n',
      '/swapfile': null,
      './lib3.sh': "echo \\$'\\' # main3.sh\n",
      'main3.sh': '. ./lib3.sh\n',
    }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of ['source ~/.bashrc', 'bash main.sh', 'bash /abs/main.sh', 'bash main.sh # main.sh', 'bash main3.sh']) expect(await scriptsDenied(c, read)).toBe(undefined)
    // A real writer still counts.
    expect(await scriptsDenied('cp x main.sh; bash main.sh', read)).toBe('unchecked')
    // On the line, a file that cannot be read stays fail-closed.
    expect(await scriptsDenied('cat /swapfile | sh', read)).toBe('unchecked')
  })

  test('a redirect without spaces or before the program does not hide a shell', async () => {
    const disk: Record<string, string | null> = { 'dump.sh': 'sops -d kilo.enc.json\n', 'ok.sh': 'echo hi\n', './ok.sh': 'echo hi\n', 'build.sh': 'echo build\n', 'big.log': null }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of [
      'sh<dump.sh',
      'bash<dump.sh',
      '< dump.sh sh',
      'FOO=1 <dump.sh sh',
      '>out.txt bash dump.sh',
      'cat<dump.sh|sh',
      'bash<<<$(cat dump.sh)',
      '2>/dev/null bash dump.sh',
      'bash <<< "bash dump.sh"',
    ]) expect(await scriptsDenied(c, read)).toBe('reads')
    for (const c of [
      './ok.sh>out.txt',
      'bash ok.sh>out.txt',
      './ok.sh 2>&1 | tail -1',
      'bash ok.sh 2>/dev/null>out.txt',
      'bash > build.log build.sh',
      'bash <<< "echo hello"',
      'echo a>b',
    ]) expect(await scriptsDenied(c, read)).toBe(undefined)
  })

  test('a substitution in an unquoted heredoc fed to a shell is judged', async () => {
    const disk: Record<string, string> = { 'dump.sh': 'sops -d kilo.enc.json\n', 'names.txt': 'a.txt\n' }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of ['bash <<EOF\n$(cat dump.sh)\nEOF', 'sh <<-EOF\n\t`cat dump.sh`\n\tEOF', 'cat <<EOF | sh\n$(< dump.sh)\nEOF']) expect(await scriptsDenied(c, read)).toBe('reads')
    expect(await scriptsDenied('cd sub && bash <<EOF\n$(cat dump.sh)\nEOF', read)).toBe('unchecked')
    for (const c of ["bash <<'EOF'\n$(cat dump.sh)\nEOF", 'bash <<"EOF"\n$(cat dump.sh)\nEOF', 'cat <<EOF > out.txt\n$(cat dump.sh)\nEOF', 'bash <<EOF\necho $(cat names.txt)\nEOF'])
      expect(await scriptsDenied(c, read)).toBe(undefined)
  })

  test('a #! line or a comment does not make a script a shell on stdin', async () => {
    const disk: Record<string, string> = {
      'README.md': 'Run `security find-generic-password -w` to see it.\n',
      'rel.sh': '#!/usr/bin/env bash\nset -e\nsed -i s/a/b/ README.md\n',
      './rel.sh': '#!/usr/bin/env bash\nset -e\nsed -i s/a/b/ README.md\n',
      'dump.sh': '#!/bin/bash\nsops -d kilo.enc.json\n',
      './dump.sh': '#!/bin/bash\nsops -d kilo.enc.json\n',
    }
    const read = async (p: string) => (p in disk ? disk[p]! : /[$*{}]/.test(p) ? null : undefined)
    for (const c of ['./rel.sh', 'bash rel.sh', 'echo ok # bash missing.sh', 'echo ok # x; bash missing.sh']) expect(await scriptsDenied(c, read)).toBe(undefined)
    for (const c of ['bash dump.sh', './dump.sh', 'echo a #x\nbash dump.sh']) expect(await scriptsDenied(c, read)).toBe('reads')
    for (const c of ['echo ${#x}; sops -d f', 'echo a#b; sops -d f', 'echo $#; sops -d f']) expect(bashDenied(c)).toBeTruthy()
    expect(bashDenied('echo ok # sops -d f')).toBeFalsy()
  })

  test('a # inside ${…} or backquotes does not hide the command after it', async () => {
    const lines = [
      'echo ${x:- #}; sops -d kilo.enc.json',
      'echo ${x:- #}; security find-generic-password -w',
      'echo ${x/ #/}; sops -d f',
      'echo `# x`; sops -d kilo.enc.json',
      'echo ${x:-${y:- #}}; sops -d f',
    ]
    for (const c of lines) expect(bashDenied(c)).toBeTruthy()
    const disk: Record<string, string> = Object.fromEntries(lines.map((l, i) => [`d${i}.sh`, `#!/bin/bash\n${l}\n`]))
    const read = async (p: string) => (p in disk ? disk[p]! : undefined)
    for (const f of Object.keys(disk)) expect(await scriptsDenied(`bash ${f}`, read)).toBe('reads')
    // A comment still ends a line after the span closes.
    expect(bashDenied('echo ${x:-a} # sops -d f')).toBeFalsy()
    expect(bashDenied('echo `true` # sops -d f')).toBeFalsy()
    // The rewrite count sees the same text: a name after `${x:- #}` counts.
    expect(uncommented('echo ${x:- #}; cp a main.sh\n# main.sh\n')).toBe('echo ${x:- #}; cp a main.sh\n\n')
    // A `#` right after a backquote stays text (round 11), which keeps more.
    expect(uncommented('echo `# x` main.sh')).toBe('echo `# x` main.sh')
  })

  test('a # right after a closing ) or backquote does not hide the command after it', async () => {
    const lines = [
      'echo $(true)#; sops -d f',
      'echo `true`#; sops -d f',
      'echo a`true`#b; sops -d f',
      'echo $((1))#; sops -d f',
      'echo <(true)#; sops -d f',
      'x=$(true)#; sops -d f',
    ]
    for (const c of lines) expect(bashDenied(c)).toBeTruthy()
    const disk: Record<string, string> = { '/abs/s.sh': '#!/bin/bash\necho $(true)#; sops -d kilo.enc.json\n' }
    const read = async (p: string) => (p in disk ? disk[p]! : undefined)
    expect(await scriptsDenied('bash /abs/s.sh', read)).toBe('reads')
    // The rewrite count keeps the text after such a `#`.
    expect(uncommented('echo $(true)#; cp a main.sh')).toBe('echo $(true)#; cp a main.sh')
    // A comment after a blank still ends the line.
    expect(bashDenied('echo ok # sops -d f')).toBeFalsy()
    expect(bashDenied('echo `true` # sops -d f')).toBeFalsy()
    expect(bashDenied('echo $(true) # sops -d f')).toBeFalsy()
    expect(bashDenied('echo ok;# sops -d f')).toBeFalsy()
  })

  test('a script reader that throws leaves the file unchecked', async () => {
    expect(await scriptsDenied('bash x.sh', async () => { throw new Error('boom') })).toBe('unchecked')
    expect(await scriptsDenied('ls', async () => { throw new Error('boom') })).toBe(undefined)
  })
})
