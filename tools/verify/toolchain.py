"""Provision the pinned Rust-to-Lean tools outside the checkout."""
from hashlib import sha256
import os
from pathlib import Path
import platform
import subprocess as sp
import tempfile

if not __debug__:
    raise SystemExit('Verification requires Python assertions; do not use -O')

VER = Path(__file__).resolve().parent
ROOT = VER.parents[1]
RUST = 'nightly-2026-11-25'
RUST_REV = '739adecd444342128b4ef32cbbd8352856cb1651'
AENEAS = 'nightly-2026.12.12-b89ab1e'
CHARON = '0.1.341'
LEAN = '4.36.0'
LEAN_REV = '611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9'
# Rust host/target triple, Lean/Aeneas archive suffixes, SHA-256s. Same
# releases as the BLAKE3, BLINCS and b3sum Rust-to-Lean checks.
HOSTS = {
    ('Linux', 'x86_64'): (
        'x86_64-unknown-linux-gnu', 'linux', 'linux-x86_64',
        '2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb',
        'acb55c886c4a2619a37b00efa012c93d07e8b23edc1f3fc43c50a3d2fa121f52',
    ),
    ('Linux', 'aarch64'): (
        'aarch64-unknown-linux-gnu', 'linux_aarch64', 'linux-aarch64',
        '35471998152191ef809418ce5bf61f8fc5f209e5e3be05b48bdc4949fdb3e726',
        '774e98b1d53b2a2f0df3fe85c1fa8df45c69ae9b7c3880732d44e3e38e98f06a',
    ),
    ('Darwin', 'arm64'): (
        'aarch64-apple-darwin', 'darwin_aarch64', 'macos-aarch64',
        '49acada8749ad1343eff1224a3d2510ac61ed53363d37b5e738e8c587e7deabd',
        'df6a7d041d5a6f38edb1a664895b1218e8f7861674f2f5376e53e59122eee720',
    ),
}


def host():
    key = (platform.system(), platform.machine().lower())
    if key not in HOSTS:
        raise SystemExit(f'Unsupported verification host: {key}; supported: {list(HOSTS)}')
    return HOSTS[key]


def outside(p: Path) -> Path:
    p = p.expanduser().resolve()
    if p.is_relative_to(ROOT):
        raise ValueError(f'choose a directory outside the repository: {p}')
    return p


def digest(path: Path) -> str:
    h = sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def archive(cache: Path, url: str, expected: str, kind: str) -> Path:
    """Install a hash-verified archive once, without overwriting any user directory."""
    dest = outside(cache / f'{kind}-{expected[:16]}')
    if dest.exists():
        if (dest / '.archive-sha256').read_text().strip() != expected:
            raise RuntimeError(f'unverified installation at {dest}; choose a fresh --toolchain-dir')
        return dest
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        src = Path(tmp) / Path(url).name
        print(f'[tools] Fetching {src.name}', flush=True)
        sp.run(['curl', '-fsSL', '--proto', '=https', '--retry', '3', '-o', src, url], check=True, timeout=900)
        if digest(src) != expected:
            raise RuntimeError(f'SHA-256 mismatch: {src.name}')
        stage = Path(tmp) / 'unpacked'
        stage.mkdir()
        args = ['--zstd', '--strip-components=1', '-xf'] if kind == 'lean' else ['-xzf']
        sp.run(['tar', *args, src, '-C', stage], check=True, timeout=300)
        (stage / '.archive-sha256').write_text(expected + '\n')
        stage.rename(dest)
    return dest


def clean_env(base):
    return {k: v for k, v in base.items() if not (
        k in ('RUSTFLAGS', 'RUSTC', 'RUSTC_BOOTSTRAP', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
              'LEAN_PATH', 'LEAN_SRC_PATH', 'LEAN_SYSROOT', 'ELAN_TOOLCHAIN', 'CARGO_TARGET_DIR')
        or k.startswith(('CARGO_PROFILE_', 'CARGO_ENCODED_RUST', 'CARGO_BUILD_RUST'))
        or (k.startswith('CARGO_TARGET_') and k.endswith('_RUSTFLAGS')))}


def pinned(env, target):
    def output(*cmd):
        return sp.check_output(cmd, env=env, cwd=ROOT, text=True, stderr=sp.STDOUT, timeout=30)

    version = output('rustc', '-vV').splitlines()
    assert f'commit-hash: {RUST_REV}' in version and f'host: {target}' in version, version
    assert CHARON in output('charon', 'version')
    assert AENEAS in output('aeneas', '-version')
    bin_dir = Path(env['LEANBIN'])
    assert LEAN_REV in output(bin_dir / 'lean', '--version')
    assert (ROOT / 'lean/lean-toolchain').read_text().strip() == f'leanprover/lean4:v{LEAN}'
    for name in ('leanexport', 'leanchecker', 'leanchecker-paranoid'):
        assert (bin_dir / name).is_file(), name
    assert (Path(env['AEB']) / '.lake/build/lib/lean/Aeneas.olean').is_file()


def prepare(cache: Path, preinstalled: bool) -> tuple[dict, str]:
    target, lean_arch, aeneas_arch, lean_hash, aeneas_hash = host()
    env = clean_env(os.environ)
    env['RUSTUP_TOOLCHAIN'] = RUST
    if preinstalled:
        lean = Path(env['LEANBIN']).resolve()
        aeneas = Path(env['AEB']).resolve().parents[1]
        assert aeneas / 'backends/lean' == Path(env['AEB']).resolve()
        cargo = outside(Path(env['CARGO_HOME']))
    else:
        cache = outside(cache)
        cache.mkdir(parents=True, exist_ok=True)
        cargo = outside(cache / 'cargo-home')
        env['CARGO_HOME'] = str(cargo)
        components = ('rustc-dev', 'rust-src', 'llvm-tools')
        have = sp.run(['rustup', 'component', 'list', '--toolchain', RUST, '--installed'],
                      env=env, text=True, capture_output=True, timeout=45)
        if have.returncode or not all(any(s.startswith(c) for s in have.stdout.splitlines()) for c in components):
            sp.run(['rustup', 'toolchain', 'install', RUST, '--profile', 'minimal',
                    '--component', ','.join(components)], check=True, env=env, timeout=900)
        lean = archive(cache, f'https://releases.lean-lang.org/lean4/v{LEAN}/lean-{LEAN}-{lean_arch}.tar.zst',
                       lean_hash, 'lean') / 'bin'
        aeneas = archive(cache, f'https://github.com/AeneasVerif/aeneas/releases/download/{AENEAS}/aeneas-{aeneas_arch}.tar.gz',
                         aeneas_hash, 'aeneas')
    backend = aeneas / 'backends/lean'
    env.update(CARGO_HOME=str(cargo), AEB=str(backend), LEANBIN=str(lean), CARGO_INCREMENTAL='0',
               PATH=os.pathsep.join([str(aeneas), str(lean), env.get('PATH', '')]))
    if not preinstalled:
        ready = backend / '.built-with'
        if not ready.exists() or ready.read_text().strip() != lean_hash or not (backend / '.lake/build/lib/lean/Aeneas.olean').is_file():
            # The cache is an optimization; the pinned library must build successfully.
            sp.run([lean / 'lake', 'exe', 'cache', 'get'], cwd=backend, env=env, timeout=1200)
            sp.run([lean / 'lake', 'build', 'Aeneas'], cwd=backend, env=env, check=True, timeout=2400)
            ready.write_text(lean_hash + '\n')
        sp.run(['cargo', 'fetch', '--locked'], cwd=ROOT, env=env, check=True, timeout=240)
    env.update(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='2')
    pinned(env, target)
    return env, target
