"""Cheap completeness and failure-path tests, no Rust/Lean installation required."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import certificate
import check
import controls
import run
import toolchain
from toolchain import ROOT, VER


class ProofGate(unittest.TestCase):
    def test_toolchain_pins(self):
        self.assertEqual((ROOT / 'lean/lean-toolchain').read_text().strip(), f'leanprover/lean4:v{toolchain.LEAN}')
        for _, _, _, lean, aeneas in toolchain.HOSTS.values():
            for h in (lean, aeneas):
                self.assertRegex(h, r'^[0-9a-f]{64}$')
        self.assertEqual(len(toolchain.HOSTS), 3)
        self.assertEqual(toolchain.digest(VER / 'spec/Blake3.lean'), check.C2SP)
        self.assertIn(check.C2SP, (VER / 'README.md').read_text())
        self.assertTrue((VER / 'spec/LICENSE-MIT').is_file())
        for h in check.TEMPLATES.values():
            self.assertRegex(h, r'^[0-9a-f]{64}$')
        dirty = {'HOME': 'home', 'RUSTC': 'bad', 'RUSTC_WORKSPACE_WRAPPER': 'bad', 'LEAN_PATH': 'bad',
                 'CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS': 'true', 'CARGO_ENCODED_RUSTFLAGS': 'bad',
                 'CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS': 'bad'}
        self.assertEqual(toolchain.clean_env(dirty), {'HOME': 'home'})

    def test_dag_covers_all_local_lean(self):
        files = {p.relative_to(VER).with_suffix('').as_posix(): p for p in VER.rglob('*.lean')}
        self.assertEqual(set(files), {*check.PROOFS, 'Bolt/TypesExternal', 'Bolt/FunsExternal'})
        for m in check.SPEC:
            files[m] = ROOT / 'lean' / (m + '.lean')
        for file in files.values():
            check.hygiene(file)
        order = [*check.SPEC, *check.ADAPTERS, *check.PROOFS]
        needed = {'Claims'}
        for mod in reversed(order):
            self.assertIn(mod, needed)
            if mod == 'Bolt/Funs':
                needed.update(['Bolt/Types', 'Bolt/FunsExternal'])
            elif mod == 'Bolt/Types':
                needed.add('Bolt/TypesExternal')
            else:
                for dep in re.findall(r'^(?:public )?import ([\w.]+)', files[mod].read_text(), flags=re.M):
                    if dep != 'Aeneas':
                        self.assertLess(order.index(dep.replace('.', '/')), order.index(mod))
                        needed.add(dep.replace('.', '/'))

    def test_fault_dag_rebuilds_every_import(self):
        self.assertEqual(check.proof_order(), check.SPEC + check.ADAPTERS + check.PROOFS)
        for mod in {c[4] for c in controls.CASES}:
            order = check.proof_order(mod)
            self.assertEqual(order[-1], mod)
            self.assertTrue(set(check.ADAPTERS) <= set(order))
            for i, m in enumerate(order):
                if m not in check.PROOFS:
                    continue
                imports = re.findall(r'^import ([\w.]+)', (VER / (m + '.lean')).read_text(), re.M)
                self.assertTrue({d.replace('.', '/') for d in imports} <= set(order[:i]))
        self.assertNotIn('spec/Blake3', check.proof_order('Routes'))
        self.assertIn('spec/Blake3', check.proof_order('Objects'))
        self.assertIn('GitBolt/Canonical', check.proof_order('Objects'))
        with self.assertRaises(AssertionError):
            check.proof_order('NoSuchProof')

    def test_bind_only_the_library_parameter(self):
        raw = b'module\nnamespace rust_bolt\n\ndef f := x\n\nend rust_bolt\n'
        self.assertEqual(check.bind_calls(raw),
                         b'module\nnamespace rust_bolt\nvariable [services : HashCalls]\n\ndef f := x\n\nend rust_bolt\n')
        for invalid in (b'', raw + raw, check.bind_calls(raw), raw.replace(b'rust_bolt', b'other')):
            with self.assertRaises(AssertionError):
                check.bind_calls(invalid)

    def test_exports_cover_rust_and_models(self):
        claims = re.findall(r'^#print axioms (\S+)$', (VER / 'Claims.lean').read_text(), re.M)
        self.assertEqual(tuple(claims), certificate.CLAIMS)
        self.assertEqual(len(set(claims)), 55)
        self.assertLessEqual(set(certificate.PATHS), set(claims))
        self.assertEqual(len(check.ROOTS), 17)
        names = set().union(*certificate.PATHS.values())
        for item in check.ROOTS:
            self.assertIn('rust_bolt.' + item.replace('::', '.'), names)
        for item in ('Notebook.checkAndRecord', 'Pin.agree', 'encodeEntry', 'Anchor.signedTagBody',
                     'canonicalTree_injective', 'canonical_invariant_under_stripped'):
            self.assertIn('GitBolt.' + item, names)
        for name in ('derive', 'observe', 'substitution', 'overlay'):
            self.assertIn('Blake3.derive_key', certificate.PATHS['BoltProof.Objects.' + name])
        self.assertTrue({'Blake3.DERIVE_KEY_CONTEXT', 'Blake3.DERIVE_KEY_MATERIAL', 'Blake3.BLAKE3_COMPRESS'}
                        <= set(certificate.PATHS['BoltProof.Derivation.phases']))
        self.assertEqual(sum(map(len, certificate.PATHS.values())), 94)

    def test_certificate_needs_a_path_not_just_two_names(self):
        rows = [
            {'meta': {'lean': {'version': toolchain.LEAN, 'githash': toolchain.LEAN_REV},
                      'format': {'version': '3.1.0'}}},
            {'in': 1, 'str': {'pre': 0, 'str': 'statement'}},
            {'in': 2, 'str': {'pre': 0, 'str': 'function'}},
            {'ie': 0, 'sort': 0}, {'ie': 1, 'const': {'name': 2}},
            {'def': {'name': 2, 'type': 0, 'value': 0}}, {'thm': {'name': 1, 'type': 0, 'value': 1}},
        ]
        with tempfile.TemporaryDirectory() as d, patch.object(certificate, 'CLAIMS', ('statement',)), \
                patch.object(certificate, 'PATHS', {'statement': ('function',)}):
            p = Path(d) / 'test.ndjson'
            p.write_text('\n'.join(map(json.dumps, rows)))
            certificate.inspect(p)
            rows[-1]['thm']['value'] = 0
            p.write_text('\n'.join(map(json.dumps, rows)))
            with self.assertRaisesRegex(AssertionError, 'missing proof dependency paths'):
                certificate.inspect(p)

    def test_axiom_reports(self):
        text = '\n'.join(f"'{claim}' depends on axioms: [propext]" for claim in certificate.CLAIMS)
        certificate.check_reports(text)
        for bad in (text.split('\n', 1)[1], text + '\n' + text, text.replace('propext', 'sorryAx', 1)):
            with self.assertRaises(AssertionError):
                certificate.check_reports(bad)

    def test_profiles_audit_the_operands(self):
        dev = 'let i2 ← nl + 1#usize\nlet offset1 ← offset + i2'
        rel = 'let i2 ← lift (Std.Usize.wrapping_add nl 1#usize)\nlet offset1 ← lift (Std.Usize.wrapping_add offset i2)'
        self.assertEqual(check.profile_delta(dev, rel)['release_wrapping_ops'], 2)
        for x, y in [(rel, dev), (dev, dev), (dev, rel.replace('nl', 'offset')),
                     (dev, rel.replace('wrapping_add', 'wrapping_sub')), (dev, rel + '\nextra'),
                     (dev + '\nmassert b', rel + '\nmassert b')]:
            with self.assertRaises(AssertionError):
                check.profile_delta(x, y)

    def test_llbc_requires_matching_target_code_and_flags(self):
        files = []
        for stem in ('lib', 'anchor', 'canonical', 'git', 'hex', 'notebook'):
            name = f'src/{stem}.rs'
            files.append({'name': {'Local': name}, 'contents': (ROOT / name).read_text(), 'crate_name': 'git_bolt'})
        data = {'preset': 'Aeneas', 'crate_name': 'git_bolt', 'files': files,
                'runtime_checks': {'overflow_checks': True, 'ub_checks': True, 'contract_checks': False},
                'target_information': [{'key': 'host', 'value': {'target_pointer_size': 8, 'is_little_endian': True}}]}
        obj = {'translated': data, 'charon_version': toolchain.CHARON, 'has_errors': False}
        check.check_inputs(obj, ROOT, 'host', 'dev')
        for target, profile in [('other', 'dev'), ('host', 'release')]:
            with self.assertRaises(AssertionError):
                check.check_inputs(obj, ROOT, target, profile)
        files[0]['contents'] += '// different'
        with self.assertRaises(AssertionError):
            check.check_inputs(obj, ROOT, 'host', 'dev')

    def test_mutations_current(self):
        names = set()
        for name, file, old, new, mod, profile in controls.CASES:
            self.assertNotIn(name, names)
            names.add(name)
            self.assertEqual((ROOT / 'src' / file).read_text().count(old), 1, name)
            self.assertNotEqual(old, new)
            self.assertIn(profile, ('dev', 'release'))
            self.assertIn(mod, check.PROOFS)
        new = {'Routes', 'TreeOrder', 'Radix'}
        self.assertEqual({c[4] for c in controls.CASES}, new | {'Oids', 'Records', 'Armor', 'Gitlinks', 'Expectations'})
        self.assertEqual(set(controls.GOALS), {c[0] for c in controls.CASES if c[4] in new})
        self.assertEqual(len(names), 31)

    def test_fault_requires_only_proof_diagnostics(self):
        err = 'Records.lean:28:4: error: unsolved goals'
        lint = 'Records.lean:32:1: error: This simp argument is unused:'
        def judge(text, *, rc=1, module='Records'):
            return controls.evidence(check.LeanError(module, rc, text), 'Records')
        self.assertEqual(judge(lint + '\n' + err), err)
        for rc in (0, 124, 2, 137, -9):
            with self.assertRaises(AssertionError):
                judge(err, rc=rc)
        with self.assertRaises(AssertionError):
            judge(err, module='Bolt/Funs')
        with self.assertRaises(AssertionError):
            judge(lint)
        for bad in ('Other' + err, 'error: missing object file', 'Records.lean:1:1: error: unexpected token',
                    'maximum recursion depth', 'timeout at whnf', 'deep recursion', 'stack overflow',
                    'excessive memory consumption', 'out of memory', 'unknown identifier', 'maximum number of steps',
                    'object file not found', 'unknown module', 'failed to synthesize', 'panicked', 'interrupted'):
            for lines in ((err, bad), (bad, err)):
                with self.assertRaises(AssertionError):
                    judge('\n'.join(lines))

    def test_disputed_terms_must_occur_in_the_first_failed_goal(self):
        err = 'Routes.lean:28:4: error: unsolved goals'
        for name, parts in controls.GOALS.items():
            disputed = '\n  '.join(parts)
            controls.require_goal(name, err, err + '\n⊢ ' + disputed)
            for bad in (err + '\n' + disputed, err + '\n' + disputed + '\n⊢ False',
                        err + '\n⊢ True\n' + err + '\n⊢ ' + disputed, err + '\n⊢ ' + parts[0]):
                with self.assertRaises(AssertionError, msg=name):
                    controls.require_goal(name, err, bad)

    def test_compact_needs_fresh_output_and_controls(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(toolchain, 'prepare') as build, \
                patch('sys.stderr'):
            out = Path(temp) / 'out'
            for args in (['--compact'], ['--compact', '--controls'], ['--compact', '--out-dir', str(out)]):
                with self.assertRaises(SystemExit):
                    run.main(args)
            build.assert_not_called()
            self.assertFalse(out.exists())

    def test_disallow_unchecked_runs_and_stale_outputs(self):
        p = subprocess.run([sys.executable, '-I', '-B', '-O', VER / 'run.py', '--help'],
                           capture_output=True, text=True, timeout=10)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('assertions', p.stderr)
        with self.assertRaises(ValueError):
            run.main(['--out-dir', str(VER / 'bad')])
        with tempfile.TemporaryDirectory() as temp:
            link = Path(temp) / 'link'
            link.symlink_to(VER, target_is_directory=True)
            with self.assertRaises(ValueError):
                toolchain.outside(link / 'test')
            with self.assertRaises(FileExistsError), run.workspace(Path(temp)):
                self.fail('must not reuse output')
            self.assertTrue(link.is_symlink())

    def test_serial_controls_cleanup_and_stop_on_first_failure(self):
        cases = controls.CASES[:3]
        calls = []
        def trial(case, folder, *_):
            calls.append(case[0])
            if len(calls) == 2:
                self.assertFalse((folder.parent / calls[0]).exists())
                raise RuntimeError('control interrupted')
            folder.mkdir()
            return {'name': case[0]}
        with tempfile.TemporaryDirectory() as temp, patch.object(controls, 'CASES', cases), \
                patch.object(controls, 'one', trial):
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                controls.run(Path(temp), 'fixture', {}, 1, keep=False)
            self.assertEqual(calls, [cases[0][0], cases[1][0]])

    def test_ci_reproduction(self):
        text = (ROOT / '.github/workflows/ci.yml').read_text().split('  rust_to_lean:', 1)[1]
        for cmd in ('python3 tools/verify/test_verify.py', 'python3 tools/verify/run.py --jobs 3 --controls'):
            self.assertIn(cmd, [l.strip() for l in text.splitlines()])
        for path in (VER / 'README.md', ROOT / 'QUALITY.md'):
            doc = path.read_text()
            self.assertIn(f'{len(certificate.CLAIMS)} claims', doc)
            self.assertIn(f'{len(controls.CASES)} planted Rust faults', doc)


if __name__ == '__main__':
    unittest.main()
