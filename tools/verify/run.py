#!/usr/bin/env python3
"""Verify unmodified git-bolt source against the Lean models, dev and release.

    python3 tools/verify/run.py --controls
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import certificate
import check
import controls
import toolchain


@contextmanager
def workspace(path):
    if path is not None:
        folder = toolchain.outside(path)
        folder.mkdir(parents=True, exist_ok=False)
        yield folder
    else:
        base = toolchain.outside(Path(tempfile.gettempdir()))
        with tempfile.TemporaryDirectory(dir=base, prefix='git-bolt-proofs-') as temp:
            yield Path(temp)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, help='retain evidence in a NEW directory outside the repository')
    parser.add_argument('--toolchain-dir', type=Path, default=Path.home() / '.cache/git-bolt-lean-verify')
    parser.add_argument('--use-env-tools', action='store_true', help='offline: use provisioned AEB, LEANBIN and CARGO_HOME')
    parser.add_argument('--bootstrap-only', action='store_true')
    parser.add_argument('--controls', action='store_true', help='require targeted rejections of planted Rust faults')
    parser.add_argument('--jobs', type=int, default=min(3, os.cpu_count() or 1), help='concurrent controls')
    parser.add_argument('--compact', action='store_true',
                        help='with --out-dir --controls retain rejection logs but not successful control builds')
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    if args.out_dir is not None and toolchain.outside(args.out_dir).exists():
        parser.error('--out-dir must not exist')
    if args.compact and (not args.controls or args.out_dir is None):
        parser.error('--compact requires --out-dir and --controls')
    if args.bootstrap_only and args.controls:
        parser.error('--bootstrap-only does not verify code or run controls')
    env, target = toolchain.prepare(args.toolchain_dir, args.use_env_tools)
    if args.bootstrap_only:
        print('[tools] ready')
        return
    with workspace(args.out_dir) as work:
        start = time.monotonic()
        print(f'[verify] {target}, output: {work}', flush=True)
        summary = check.positive(work, target, env)
        if args.controls:
            summary['controls'] = controls.run(work, target, env, args.jobs,
                                               keep=args.out_dir is not None and not args.compact)
        assert summary['sources'] == check.sources(), 'source changed during proof run'
        summary['seconds'] = round(time.monotonic() - start, 2)
        (work / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        print(f'[verify] PASS: {len(certificate.CLAIMS)} claims on dev + release, '
              f'{len(summary.get("controls", []))} controls, {summary["seconds"]}s')


if __name__ == '__main__':
    main()
