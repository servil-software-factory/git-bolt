"""Audit declaration dependencies and replay the exported proof terms."""
from array import array
import json
from pathlib import Path
import re
import subprocess as sp

from toolchain import LEAN, LEAN_REV, digest

AXIOMS = {'propext', 'Classical.choice', 'Quot.sound'}
CLAIMS = tuple('BoltProof.' + s for s in '''
kind_eq oid_eq oid_order oid_view oid_bytes_injective key_injective digest_injective
Records.get_exact Records.record Records.added Records.matched Records.collision
Records.preserves Records.never_overwrites Records.sticky_collision Records.refines
Expectations.exact_result Expectations.conflict Expectations.refines Expectations.retains
Links.directory_bit Links.write_tagged Links.refines Links.prefix_free
Armor.exact_bytes Armor.exact_marker Armor.ignores_suffix Armor.refines
Radix.octal_bytes Radix.hex_bytes Radix.uppercase TreeOrder.raw TreeOrder.ordered TreeOrder.equal
Routes.labels Routes.setup Routes.file Routes.stream Routes.prepared Routes.directory Routes.commit Routes.one_shot
Derivation.literal Derivation.bytes_injective Derivation.phases Derivation.possible Derivation.one_shot
Derivation.slots Derivation.ready Objects.distinct Objects.derive Objects.changed Objects.observe
Objects.substitution Objects.overlay
'''.split())

# Require paths from the named statements themselves. Finding two unrelated
# declarations somewhere in the same export is not evidence of a connection.
PATHS = {
    'BoltProof.oid_view': ('rust_bolt.git.GitOid.format', 'rust_bolt.git.GitOid.as_bytes'),
    'BoltProof.oid_eq': ('rust_bolt.git.GitOid.Insts.CoreCmpPartialEqGitOid.eq',),
    'BoltProof.Records.refines': (
        'rust_bolt.notebook.Notebook.check_and_record', 'GitBolt.Notebook.checkAndRecord',
        'rust_bolt.git.ObjKind.Insts.CoreCmpPartialEqObjKind.eq',
        'rust_bolt.git.GitOid.Insts.CoreCmpOrd.cmp', 'BoltProof.Records.record',
    ),
    'BoltProof.Records.sticky_collision': (
        'rust_bolt.notebook.Notebook.get', 'rust_bolt.notebook.Notebook.check_and_record',
        'BoltProof.Records.never_overwrites', 'BoltProof.Records.collision',
    ),
    'BoltProof.Expectations.retains': ('rust_bolt.hex.agree', 'GitBolt.Pin.agree',
                                       'GitBolt.Pin.agree_ok_preserves_some'),
    'BoltProof.Links.directory_bit': ('rust_bolt.canonical.is_dir_mode',),
    'BoltProof.Links.refines': ('rust_bolt.canonical.GitlinkTargetOid.write_tagged', 'GitBolt.encodeEntry'),
    'BoltProof.Links.prefix_free': ('rust_bolt.canonical.GitlinkTargetOid.write_tagged',
                                    'GitBolt.encodeEntry_prefix_free'),
    'BoltProof.Armor.refines': ('rust_bolt.anchor.signed_tag_body', 'GitBolt.Anchor.signedTagBody'),
    'BoltProof.Armor.ignores_suffix': ('rust_bolt.anchor.signed_tag_body_loop.body', 'BoltProof.Armor.exact_bytes'),
    'BoltProof.Radix.octal_bytes': (
        'rust_bolt.canonical.is_all_octal', 'rust_bolt.checkAll',
        'rust_bolt.canonical.is_all_octal.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool.call_mut',
    ),
    'BoltProof.Radix.hex_bytes': (
        'rust_bolt.hex.is_lower_hex', 'rust_bolt.checkAll',
        'rust_bolt.hex.is_lower_hex.closure.Insts.CoreOpsFunctionFnMutTupleU8Bool.call_mut',
    ),
    'BoltProof.TreeOrder.ordered': (
        'rust_bolt.canonical.git_tree_name_cmp', 'BoltProof.TreeOrder.raw', 'BoltProof.TreeOrder.key',
        'rust_bolt.Slice.Insts.CoreCmpOrd.cmp', 'rust_bolt.core.option.Option.Insts.CoreCmpOrd.cmp',
        'List.compare_append_append_of_length_eq',
    ),
    'BoltProof.Routes.labels': ('rust_bolt.canonical.CTX_FILE', 'rust_bolt.canonical.CTX_DIR',
                                'rust_bolt.canonical.CTX_COMMIT'),
    'BoltProof.Routes.setup': ('rust_bolt.canonical.ContextKeys.new', 'BoltProof.Routes.labels',
                               'rust_bolt.blake3_servil_core.initialize',
                               'rust_bolt.blake3_servil_core.throughput.context_key'),
    'BoltProof.Routes.file': (
        'rust_bolt.canonical.ContextKeys.hash_file', 'rust_bolt.canonical.SMALL_BLOB_THRESHOLD',
        'rust_bolt.blake3_servil_core.Mode.DeriveKeyWith', 'rust_bolt.blake3_servil_core.throughput.TreeHasher.new',
        'rust_bolt.blake3_servil_core.throughput.TreeHasher.on_this_core',
        'rust_bolt.blake3_servil_core.throughput.TreeHasher.hash', 'rust_bolt.blake3_servil_core.Hash.as_bytes',
    ),
    'BoltProof.Routes.stream': ('rust_bolt.canonical.ContextKeys.file_hasher',
                                'rust_bolt.blake3_servil_core.incremental.Hasher.new'),
    'BoltProof.Routes.prepared': ('rust_bolt.canonical.hash_prepared',
                                  'rust_bolt.blake3_servil_core.convenience.hash_with'),
    'BoltProof.Routes.directory': ('rust_bolt.canonical.ContextKeys.hash_dir', 'BoltProof.Routes.prepared'),
    'BoltProof.Routes.commit': ('rust_bolt.canonical.ContextKeys.hash_commit', 'BoltProof.Routes.prepared'),
    'BoltProof.Routes.one_shot': ('rust_bolt.canonical.hash_with_context_key', 'BoltProof.Routes.prepared'),
    'BoltProof.Derivation.phases': ('Blake3.derive_key', 'Blake3.DERIVE_KEY_CONTEXT',
                                    'Blake3.DERIVE_KEY_MATERIAL', 'Blake3.wordsLE', 'Blake3.BLAKE3_COMPRESS'),
    'BoltProof.Derivation.possible': ('BoltProof.Derivation.Library', 'Blake3.blake3'),
    'BoltProof.Derivation.one_shot': ('BoltProof.Routes.one_shot', 'BoltProof.Derivation.phases'),
    'BoltProof.Derivation.ready': ('BoltProof.Routes.setup', 'BoltProof.Derivation.literal'),
    'BoltProof.Objects.derive': (
        'BoltProof.Derivation.ready', 'BoltProof.Derivation.slots', 'BoltProof.Derivation.phases',
        'rust_bolt.canonical.ContextKeys.new', 'rust_bolt.canonical.ContextKeys.hash_file',
        'rust_bolt.canonical.ContextKeys.hash_dir', 'rust_bolt.canonical.ContextKeys.hash_commit',
        'Blake3.derive_key',
    ),
    'BoltProof.Objects.changed': ('BoltProof.Objects.derive', 'BoltProof.Objects.Collision',
                                  'BoltProof.Records.sticky_collision', 'rust_bolt.notebook.Notebook.check_and_record'),
    'BoltProof.Objects.observe': ('BoltProof.Objects.changed', 'BoltProof.Records.added', 'Blake3.derive_key'),
    'BoltProof.Objects.substitution': ('GitBolt.canonicalTree_injective', 'BoltProof.Objects.changed',
                                      'rust_bolt.canonical.ContextKeys.hash_dir', 'Blake3.derive_key'),
    'BoltProof.Objects.overlay': ('GitBolt.canonical_invariant_under_stripped', 'BoltProof.Objects.derive',
                                 'rust_bolt.canonical.ContextKeys.hash_commit', 'Blake3.derive_key'),
}


def check_reports(output: str) -> None:
    reports = re.findall(r"^'([^'\n]+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])$",
                         output, flags=re.M)
    assert tuple(name for name, _ in reports) == CLAIMS, 'missing or extra axiom reports'
    for name, text in reports:
        assert {a.strip() for a in text.split(',') if a.strip()} <= AXIOMS, (name, text)


def inspect(path: Path) -> dict:
    names = {0: ''}
    kind = {}
    bodies = {}
    # Each expression has up to three children. -1 is empty, -2-i is a
    # reference to constant i. Traverse types and values, including lets.
    edges = array('i')

    def declare(k: str, item: dict) -> None:
        name = names[item['name']]
        assert name and name not in kind, name
        assert not item.get('isUnsafe', False) and item.get('safety', 'safe') == 'safe', name
        if k == 'opaque':
            assert name in {'System.Platform.getNumBits', 'String.Internal.append', 'Lean.opaqueId'} or \
                name.startswith('Aeneas.Std.wrapped.'), name
        kind[name] = k
        if k in ('def', 'thm', 'opaque', 'types', 'ctors'):
            bodies[name] = (item['type'], item.get('value', -1))

    with path.open('rb') as stream:
        meta = json.loads(next(stream))['meta']
        assert meta['lean'] == {'version': LEAN, 'githash': LEAN_REV} and meta['format']['version'] == '3.1.0'
        for row in map(json.loads, stream):
            if 'in' in row:
                node = row.get('str') or row['num']
                assert row['in'] not in names
                names[row['in']] = (names[node['pre']] + '.' + str(node.get('str', node.get('i')))).lstrip('.')
            elif 'ie' in row:
                index = row.pop('ie')
                assert len(edges) == index * 3
                (tag, e), = row.items()
                a = b = c = -1
                if tag == 'app':
                    a, b = e['fn'], e['arg']
                elif tag == 'const':
                    a = -2 - e['name']
                elif tag == 'proj':
                    a, b = e['struct'], -2 - e['typeName']
                elif tag in ('lam', 'forallE', 'letE'):
                    a, b, c = e['type'], e['body'], e.get('value', -1)
                else:
                    assert tag in ('strVal', 'natVal', 'sort', 'bvar'), tag
                edges.extend((a, b, c))
            elif 'il' not in row:
                (tag, item), = row.items()
                if tag == 'inductive':
                    for k in ('types', 'ctors', 'recs'):
                        for component in item[k]:
                            declare(k, component)
                else:
                    assert tag in ('def', 'thm', 'opaque', 'axiom', 'quot'), tag
                    declare(tag, item)
    used_axioms = {n for n, k in kind.items() if k == 'axiom'}
    assert used_axioms <= AXIOMS
    assert not {'sorryAx', 'Lean.ofReduceBool', 'Lean.ofReduceNat'} & kind.keys()
    for claim in CLAIMS:
        assert kind.get(claim) == 'thm', claim

    def reaches(root, required):
        missing = set(required)
        stack = list(bodies[root])
        seen = {-1}
        while stack and missing:
            i = stack.pop()
            if i in seen:
                continue
            seen.add(i)
            if i < 0:
                name = names[-2 - i]
                missing.discard(name)
                stack.extend(bodies.get(name, ()))
            else:
                stack.extend(edges[3*i : 3*i+3])
        assert not missing, f'{root}: missing proof dependency paths to {missing}'

    for claim, required in PATHS.items():
        assert claim in CLAIMS and required
        reaches(claim, required)
    return {'declarations': len(kind), 'expressions': len(edges) // 3, 'claims': list(CLAIMS),
            'axioms': sorted(used_axioms), 'paths': PATHS}


def export_and_replay(folder: Path, env: dict) -> dict:
    tools = Path(env['LEANBIN'])
    cert = folder / 'proof.ndjson'
    with cert.open('xb') as output:
        sp.run([tools / 'leanexport', 'Claims', '--', *CLAIMS], cwd=folder, env=env,
               check=True, timeout=240, stdout=output)
    assert 0 < cert.stat().st_size < 256 * 1024 * 1024
    sha = digest(cert)
    report = inspect(cert)
    replay = {k: v for k, v in env.items() if k not in ('LEAN_PATH', 'LEAN_SRC_PATH', 'LEAN_SYSROOT')}
    checkers = ['leanchecker', 'leanchecker-paranoid']
    for tool in checkers:
        result = sp.check_output([tools / tool, '--from-export', cert], cwd=folder, env=replay,
                                 stderr=sp.STDOUT, text=True, timeout=240)
        assert result.strip() == 'Lean default kernel accepts the solution', (tool, result[:1200])
        assert digest(cert) == sha, 'export changed during replay'
    return report | {'checkers': checkers, 'sha256': sha, 'bytes': cert.stat().st_size}
