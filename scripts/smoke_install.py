"""Install a locally built wheel in an isolated venv and exercise its CLI."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv

ROOT = Path(__file__).resolve().parents[1]


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: smoke_install.py WHEEL_DIRECTORY')
    wheels = list(Path(sys.argv[1]).resolve().glob('changequorum-*.whl'))
    if len(wheels) != 1:
        raise SystemExit('exactly one ChangeQuorum wheel required')
    env = dict(os.environ)
    env.pop('PYTHONPATH', None)
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        target = folder / 'venv'
        venv.EnvBuilder(with_pip=True).create(target)
        executable = target / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        subprocess.run([str(executable), '-m', 'pip', 'install', '--no-index', '--no-deps', str(wheels[0])], check=True, cwd=folder, env=env, timeout=120)
        def run(args, expected):
            p = subprocess.run([str(executable), '-I', '-m', 'changequorum', *args], cwd=folder, env=env, capture_output=True, text=True, timeout=30)
            if p.returncode != expected:
                raise SystemExit(f'installed CLI unexpected exit: {p.returncode}')
            return p.stdout
        version = run(['--version'], 0).strip().split()[-1]
        if not wheels[0].name.startswith(f'changequorum-{version}-'):
            raise SystemExit('wheel/CLI version mismatch')
        args = ['--policy', str(ROOT/'examples/policy.json'), '--format', 'json']
        baseline = ['--plan', str(ROOT/'examples/baseline.json')]
        candidate = ['--plan', str(ROOT/'examples/candidate.json')]
        assert json.loads(run(['audit', *args, *baseline], 0))['finding_count'] == 0
        assert json.loads(run(['compare', *args, *candidate, '--baseline', str(ROOT/'examples/baseline.json')], 1))['finding_count'] == 9
        run(['audit', '--policy', 'missing.json', *candidate], 2)
        command = target / ('Scripts/changequorum.exe' if os.name == 'nt' else 'bin/changequorum')
        result = subprocess.run([str(command), '--version'], cwd=folder, env=env, capture_output=True, text=True, check=True, timeout=30)
        assert result.stdout.strip() == f'ChangeQuorum {version}'
    print('Installed wheel smoke passed: version, healthy plan, blocked regression, invalid input and entry point.')


if __name__ == '__main__':
    main()
