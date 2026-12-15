"""Planted faults. Only the specified Lean proof may reject a case."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
import re
import shutil
import time

import check
from toolchain import ROOT, outside

# ID, Rust file, unique text, replacement, first failing proof module, profile
CASES = (
    ('sha256_format', 'git.rs',
     'Self::Sha256(_) => ObjectFormat::Sha256,',
     'Self::Sha256(_) => ObjectFormat::Sha1,', 'Oids', 'dev'),
    ('sha256_truncated', 'git.rs',
     'Self::Sha256(b) => b,',
     'Self::Sha256(b) => &b[..20],', 'Oids', 'release'),
    ('get_wrong_kind', 'notebook.rs',
     '(k == kind).then_some(d)', '(k != kind).then_some(d)', 'Records', 'dev'),
    ('digest_or_kind', 'notebook.rs',
     'if k == kind && recorded == observed',
     'if k == kind || recorded == observed', 'Records', 'release'),
    ('match_disagreement', 'notebook.rs',
     'if k == kind && recorded == observed',
     'if k == kind && recorded != observed', 'Records', 'dev'),
    ('overwrite_on_error', 'notebook.rs',
     'Some(&(_, recorded)) => Err(Collision { kind, oid, recorded, observed }),',
     'Some(&(_, recorded)) => { self.entries.insert(oid, (kind, observed)); Err(Collision { kind, oid, recorded, observed }) },',
     'Records', 'release'),
    ('insert_as_blob', 'notebook.rs',
     'self.entries.insert(oid, (kind, observed));',
     'self.entries.insert(oid, (ObjKind::Blob, observed));', 'Records', 'release'),
    ('conflicting_pins_match', 'hex.rs',
     'if x != y => Err(on_conflict(&x, &y)),',
     'if x == y => Err(on_conflict(&x, &y)),', 'Expectations', 'dev'),
    ('drop_second_pin', 'hex.rs',
     '(None, y) => Ok(y),', '(None, _) => Ok(None),', 'Expectations', 'release'),
    ('wrong_directory', 'canonical.rs',
     '    mode_val == 0o040000', '    mode_val == 0o100644', 'Gitlinks', 'dev'),
    ('alias_gitlink_tags', 'canonical.rs',
     'const GITLINK_TAG_BLAKE3: u8 = 0x02;',
     'const GITLINK_TAG_BLAKE3: u8 = 0x03;', 'Gitlinks', 'release'),
    ('suffix_tag', 'canonical.rs',
     '        dst.push(tag);\n        dst.extend_from_slice(bytes);',
     '        dst.extend_from_slice(bytes);\n        dst.push(tag);', 'Gitlinks', 'dev'),
    ('wrong_armor_prefix', 'anchor.rs',
     'rest.starts_with(b"-----BEGIN ")', 'rest.starts_with(b"-----BEGIN:")', 'Armor', 'dev'),
    ('miss_lf', 'anchor.rs',
     "rest.iter().position(|&b| b == b'\\n')", "rest.iter().position(|&b| b == b'\\r')", 'Armor', 'release'),
    ('keep_unsigned_tail', 'anchor.rs',
     'return &body[..offset];', 'return &body[..body.len()];', 'Armor', 'release'),
)

# A proof diagnostic cannot cover up a *second* unrelated Lean failure.
# Like the BLAKE3 suite, allow only known collateral lints beside a failed
# goal. They are not evidence on their own.
_LOCATION = re.compile(r'^(.+\.lean):\d+:\d+: error(?:\([^)]*\))?: (.*)$')
_UNLOCATED = re.compile(r'(?:^|:)\s*error(?:\([^)]*\))?:', re.I)
_SECONDARY = {'This simp argument is unused:', 'unused termination hints, function is not recursive'}
_PROOF = ('unsolved goals', 'Tactic `', 'Type mismatch', 'Application type mismatch',
          'Not a definitional equality: the left-hand side', 'omega could not', '`simp` made no progress')
_INVALID = ('timeout', 'timed out', 'maximum number of steps', 'maximum number of heartbeats',
            'maximum recursion depth', 'deep recursion', 'excessive memory consumption',
            'out of memory', 'stack overflow', 'unknown identifier', 'unknown constant',
            'internal error', 'segmentation fault', 'interrupted')


def evidence(error: check.LeanError, expected: str) -> str:
    if error.module != expected or error.rc != 1:
        raise AssertionError(f'expected proof failure in {expected}, got {error}')
    first = None
    for line in error.output.splitlines():
        loc = _LOCATION.match(line)
        message = loc[2] if loc else line
        if any(bad in message.lower() for bad in _INVALID):
            raise AssertionError(f'not a proof rejection: {line}')
        if not loc:
            if _UNLOCATED.search(line):
                raise AssertionError(f'unlocated error: {line}')
            continue
        if loc[1] != expected + '.lean':
            raise AssertionError(f'unexpected error location: {line}')
        if message in _SECONDARY:
            continue
        if not message.startswith(_PROOF):
            raise AssertionError(f'unexpected diagnostic: {line}')
        first = first or line
    if not first:
        raise AssertionError(f'no proof diagnostic: {error}')
    return first


def one(case, folder: Path, baseline: Path, target: str, env: dict) -> dict:
    name, file, old, new, mod, profile = case
    start = time.monotonic()
    folder = outside(folder)
    folder.mkdir()
    src = folder / 'candidate'
    src.mkdir()
    for path in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy2(ROOT / path, src / path)
    shutil.copytree(ROOT / 'src', src / 'src')
    rust = src / 'src' / file
    text = rust.read_text()
    assert old != new and text.count(old) == 1, f'update control {name}'
    rust.write_text(text.replace(old, new, 1))
    try:
        check.verify(src, folder, profile, target, env, stop_after=mod)
    except check.LeanError as error:
        line = evidence(error, mod)
    else:
        raise AssertionError(f'{name}: missing proof failure')

    def functions(path):
        generated = (path / profile / 'raw/Funs.lean').read_text()
        return re.sub(r'/-.*?-/', '', generated, flags=re.S)

    assert functions(folder) != functions(baseline), f'{name}: no change to extracted functions'
    obj = folder / profile / 'obj'
    assert (obj / 'Bolt/Funs.olean').is_file() and not (obj / (mod + '.olean')).exists()
    elapsed = round(time.monotonic() - start, 2)
    print(f'[controls] {name} ({profile}): {line} ({elapsed}s)', flush=True)
    return {'name': name, 'module': mod, 'profile': profile, 'diagnostic': line, 'seconds': elapsed}


def run(work: Path, target: str, env: dict, jobs: int, keep: bool) -> list[dict]:
    assert jobs > 0
    root = outside(work / 'controls')
    root.mkdir()
    remaining = iter(CASES)
    results = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = {}
        while len(results) < len(CASES):
            while len(pending) < jobs and (case := next(remaining, None)) is not None:
                name = case[0]
                pending[pool.submit(one, case, root / name, work, target, env)] = name
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for task in done:
                name = pending.pop(task)
                assert name not in results, f'duplicate control {name}'
                results[name] = task.result()
                if not keep:
                    shutil.rmtree(root / name)
    return [results[case[0]] for case in CASES]
