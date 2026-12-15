"""Fresh, unmodified Rust → Lean extraction and proof build, used by both gates."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import time

import certificate
from toolchain import CHARON, ROOT, VER, digest, outside

ROOTS = (
    'notebook::Notebook::check_and_record', 'notebook::Notebook::get',
    'canonical::GitlinkTargetOid::write_tagged', 'canonical::is_dir_mode',
    'git::GitOid::format', 'git::GitOid::as_bytes', 'hex::agree', 'anchor::signed_tag_body',
    'canonical::ContextKeys::new', 'canonical::ContextKeys::hash_file',
    'canonical::ContextKeys::hash_dir', 'canonical::ContextKeys::hash_commit',
    'canonical::hash_with_context_key', 'canonical::ContextKeys::file_hasher',
    'canonical::git_tree_name_cmp', 'hex::is_lower_hex', 'canonical::is_all_octal',
)
SPEC = ('GitBolt/Notebook', 'GitBolt/Pin', 'GitBolt/Tree', 'GitBolt/Anchor', 'GitBolt/Canonical')
C2SP = 'ef233d0586e1ba85ea3634be9fefb6721937504579ec50d73b47f300d092fd65'
ADAPTERS = ('Bolt/TypesExternal', 'Bolt/Types', 'Bolt/FunsExternal', 'Bolt/Funs')
PROOFS = ('Oids', 'Render', 'Records', 'Expectations', 'Gitlinks', 'Armor', 'BodyLines',
          'Routes', 'Radix', 'TreeOrder', 'spec/Blake3', 'Derivation', 'Objects', 'Claims')
# Check the complete external interface requested by the pinned translator.
# Templates are never compiled; Bolt/*External.lean implements these calls.
TEMPLATES = {
    'TypesExternal_Template.lean': 'f05a1e0cea6d1db55f70c533f8027521cf0f37966fe05e6293c77e6c1bfc523a',
    'FunsExternal_Template.lean': 'bc968a1e78e4ae909b0e8d8724817e7b3089e0aaed1a7630e9320855811b0f65',
}
BAD = re.compile(r'\b(?:sorry|sorryAx|axiom|admit|native_decide|Lean\.ofReduceBool|Lean\.ofReduceNat|run_cmd|addDecl|elab)\b'
                 r'|^\s*(?:unsafe|opaque|#exit|initialize)\b|debug\.skipKernelTC', re.M)


def sources() -> dict:
    assert digest(VER / 'spec/Blake3.lean') == C2SP, 'check the pinned C2SP model'
    files = [ROOT / 'Cargo.lock', ROOT / 'Cargo.toml', *(ROOT / 'src').rglob('*.rs'),
             *(ROOT / 'lean' / (m + '.lean') for m in SPEC), *VER.rglob('*.lean'), *VER.glob('*.py')]
    return {p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(files)}


def hygiene(path: Path) -> None:
    code = path.read_text()
    while '/-' in code:
        clean = re.sub(r'/-((?!/-|-/).)*-/', ' ', code, flags=re.S)
        assert clean != code, f'unclosed block comment in {path}'
        code = clean
    bad = BAD.search(re.sub(r'--[^\n]*', ' ', code))
    assert not bad, f'disallowed token {bad.group(0)} in {path}'


def check_inputs(doc: dict, source: Path, target: str, profile: str) -> dict:
    data = doc['translated']
    assert doc['charon_version'] == CHARON and doc['has_errors'] is False
    assert data['preset'] == 'Aeneas' and data['crate_name'] == 'git_bolt'
    (machine,) = data['target_information']
    assert machine['key'] == target and machine['value']['target_pointer_size'] == 8
    assert machine['value']['is_little_endian'] is True
    assert profile in ('dev', 'release')
    assert data['runtime_checks'] == {'overflow_checks': profile == 'dev', 'ub_checks': profile == 'dev',
                                      'contract_checks': False}
    files = {}
    for entry in data['files']:
        if entry and entry['crate_name'] == 'git_bolt':
            name = entry['name']['Local']
            p = source / name
            assert p.resolve().is_relative_to(source.resolve()) and p.read_bytes() == entry['contents'].encode(), name
            files[name] = digest(p)
    assert {f'src/{f}.rs' for f in ('lib', 'notebook', 'anchor', 'canonical', 'git', 'hex')} <= files.keys()
    return files


def extract(source: Path, folder: Path, profile: str, target: str, env: dict) -> dict:
    raw = folder / 'raw'
    raw.mkdir(parents=True)
    llbc = folder / 'bolt.llbc'
    cmd = ['charon', 'cargo', '--sysroot', 'default', '--preset=aeneas', '--dest-file', llbc]
    for root in ROOTS:
        cmd += ['--start-from', 'crate::' + root]
    cmd += ['--opaque', 'core::fmt::_', '--opaque', 'alloc::fmt::_',
            '--opaque', 'blake3_servil_core::_', '--include', 'blake3_servil_core::Mode',
            '--', '--lib', '--locked', '--target', target]
    if profile == 'release':
        cmd += ['--release']
    with (folder / 'charon.log').open('x') as log:
        sp.run(cmd, cwd=source, env=dict(env, CARGO_TARGET_DIR=str(folder / 'target')),
               check=True, stdout=log, stderr=sp.STDOUT, timeout=300)
    inputs = check_inputs(json.loads(llbc.read_bytes()), source, target, profile)
    log = folder / 'aeneas.log'
    with log.open('x') as f:
        sp.run(['aeneas', '-backend', 'lean', '-namespace', 'rust_bolt', '-split-files', '-no-progress-bar',
                '-emit-json', '-max-heartbeats', '8000000', '-max-recdepth', '16000', '-print-error-emitters',
                '-filter-trait-methods', '-dest', raw, llbc], cwd=source, env=env, check=True, timeout=240,
               stdout=f, stderr=sp.STDOUT)
    text = re.sub(r'\033\[[0-9;]*m', '', log.read_text())
    assert not any(s in text for s in ('[Error', '[Warn', 'partial file')), log
    files = {p.name: digest(p) for p in raw.glob('*.lean')}
    assert set(files) == {'Types.lean', 'Funs.lean', *TEMPLATES}
    for name, sha in TEMPLATES.items():
        assert files[name] == sha, f'{name}: review the new standard library boundary'
    return {'inputs': inputs, 'llbc': digest(llbc), 'generated': files}


def bind_calls(raw: bytes) -> bytes:
    """Supply the external call dictionary, leaving every extracted body intact."""
    header = b'\nnamespace rust_bolt\n'
    binder = b'variable [services : HashCalls]\n'
    assert raw.count(header) == 1 and b'HashCalls' not in raw
    result = raw.replace(header, header + binder)
    assert result.replace(binder, b'') == raw
    return result


def proof_order(stop_after=None) -> tuple[str, ...]:
    """Fresh full proofs for certificates; just the target's dependencies for faults."""
    order = SPEC + ADAPTERS + PROOFS
    if stop_after is None:
        return order
    assert stop_after in PROOFS
    needed = {stop_after}
    for mod in reversed(PROOFS):
        if mod in needed:
            text = (VER / (mod + '.lean')).read_text()
            for dep in re.findall(r'^(?:public )?import ([\w.]+)', text, re.M):
                needed.add(dep.replace('.', '/'))
    assert 'Bolt/Funs' in needed and needed <= set(order)
    return tuple(m for m in order if m in needed or m in ADAPTERS)


def profile_delta(dev: str, release: str) -> dict:
    # Audit the two raw inputs; no arithmetic normalization for compilation.
    pairs = [
        ('let i2 ← nl + 1#usize', 'let i2 ← lift (Std.Usize.wrapping_add nl 1#usize)'),
        ('let offset1 ← offset + i2', 'let offset1 ← lift (Std.Usize.wrapping_add offset i2)'),
    ]
    assert 'massert ' not in dev + release
    assert 'wrapping_' not in dev and release.count('wrapping_') == len(pairs)
    for checked, wrap in pairs:
        assert dev.count(checked) == release.count(wrap) == 1
        release = release.replace(wrap, checked)
    assert dev == release, 'unaudited dev/release difference'
    return {'types_identical': True, 'dev_wrapping_ops': 0, 'release_wrapping_ops': len(pairs)}


class LeanError(Exception):
    def __init__(self, module, rc, output):
        self.module, self.rc, self.output = module, rc, output
        super().__init__(f'{module}: Lean exited {rc}\n{output[:1500]}')


def verify(source: Path, work: Path, profile: str, target: str, env: dict, *, stop_after=None) -> dict:
    start = time.monotonic()
    folder = outside(work / profile)
    folder.mkdir(parents=True)
    info = extract(source, folder, profile, target, env)
    obj = folder / 'obj'
    gen = folder / 'gen'
    logs = folder / 'logs'
    logs.mkdir()
    (gen / 'Bolt').mkdir(parents=True)
    shutil.copyfile(folder / 'raw/Types.lean', gen / 'Bolt/Types.lean')
    bound = gen / 'Bolt/Funs.lean'
    bound.write_bytes(bind_calls((folder / 'raw/Funs.lean').read_bytes()))
    info['bound_funs'] = digest(bound)
    backend = Path(env['AEB'])
    packages = [p / '.lake/build/lib/lean' for p in sorted((backend / '.lake/packages').iterdir())]
    libs = [obj, backend / '.lake/build/lib/lean', *(p for p in packages if p.is_dir())]
    lean = dict(env, LEAN_PATH=os.pathsep.join(map(str, libs)))
    for mod in proof_order(stop_after):
        root = ROOT / 'lean' if mod in SPEC else (gen if mod in ('Bolt/Types', 'Bolt/Funs') else VER)
        src = root / (mod + '.lean')
        hygiene(src)
        dest = obj / (mod + '.olean')
        dest.parent.mkdir(parents=True, exist_ok=True)
        # The existing spec files build without the Aeneas or Mathlib prelude.
        local = dict(env, LEAN_PATH=str(obj)) if mod in SPEC or mod == 'spec/Blake3' else lean
        # The service dictionary must remain a parameter at every call,
        # not a global instance. Exempt just those two modules from this lint.
        options = ['-Dweak.linter.concreteInstances=false'] if mod in ('Bolt/FunsExternal', 'Bolt/Funs') else []
        run = sp.run([Path(env['LEANBIN']) / 'lean', '-s', '192000', '-DwarningAsError=true',
                      *options, '-o', dest, mod + '.lean'], cwd=root, env=local, text=True, timeout=150,
                     stdout=sp.PIPE, stderr=sp.STDOUT)
        (logs / (mod.replace('/', '.') + '.log')).write_text(run.stdout)
        if run.returncode:
            raise LeanError(mod, run.returncode, run.stdout)
        assert dest.is_file() and not re.search(r'(?:error|warning)[:(]|sorryAx', run.stdout), mod
        if mod == stop_after:
            raise AssertionError(f'mutation survived: {mod}')
        if mod == 'Claims':
            certificate.check_reports(run.stdout)
    assert stop_after is None, f'unknown proof target {stop_after}'
    info['certificate'] = certificate.export_and_replay(folder, lean)
    info['seconds'] = round(time.monotonic() - start, 2)
    return info


def positive(work: Path, target: str, env: dict) -> dict:
    snapshot = sources()
    builds = {}
    for p in ('dev', 'release'):
        builds[p] = verify(ROOT, work, p, target, env)
        proof = builds[p]['certificate']
        print(f'[verify] {p}: {len(proof["claims"])} claims; both kernels accepted {proof["sha256"][:16]} '
              f'({builds[p]["seconds"]}s)', flush=True)
    assert builds['dev']['inputs'] == builds['release']['inputs']
    assert builds['dev']['generated']['Types.lean'] == builds['release']['generated']['Types.lean']
    delta = profile_delta(*[(work / p / 'raw/Funs.lean').read_text() for p in ('dev', 'release')])
    assert sources() == snapshot, 'inputs changed during verification'
    return {'target': target, 'profiles': builds, 'profile_delta': delta, 'sources': snapshot}
