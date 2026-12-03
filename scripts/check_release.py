"""Validate version and artifact identity; write checksums without external dependencies."""
import hashlib
from pathlib import Path
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser

ROOT = Path(__file__).resolve().parents[1]


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: check_release.py DIST_DIRECTORY')
    folder = Path(sys.argv[1])
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
    wheel = folder / f'changequorum-{version}-py3-none-any.whl'
    sdist = folder / f'changequorum-{version}.tar.gz'
    if set(folder.glob('*.whl')) != {wheel} or set(folder.glob('*.tar.gz')) != {sdist}:
        raise SystemExit('expected exactly one matching wheel and source distribution')
    with zipfile.ZipFile(wheel) as archive:
        if archive.testzip() is not None:
            raise SystemExit('wheel CRC failed')
        entries = archive.namelist()
        metadata = [n for n in entries if n.endswith('.dist-info/METADATA')]
        if len(metadata) != 1:
            raise SystemExit('invalid wheel metadata')
        meta = BytesParser().parsebytes(archive.read(metadata[0]))
        if meta['Version'] != version or meta.get_all('Requires-Dist'):
            raise SystemExit('wheel version/dependency mismatch')
        required = {'changequorum/__init__.py', 'changequorum/cli.py', 'changequorum/model.py', 'changequorum/engine.py'}
        if not required <= set(entries):
            raise SystemExit('wheel missing implementation')
    with tarfile.open(sdist, 'r:gz') as archive:
        prefix = f'changequorum-{version}/'
        files = {m.name.removeprefix(prefix) for m in archive.getmembers() if m.isfile() and m.name.startswith(prefix)}
        required = {'README.md', 'README.en.md', 'LICENSE', 'pyproject.toml', 'tests/test_changequorum.py', 'examples/policy.json', 'docs/THREAT_MODEL.md', 'src/changequorum/engine.py'}
        if not required <= files:
            raise SystemExit('source distribution missing expected files')
    with (folder/'SHA256SUMS').open('w', encoding='utf-8', newline='\n') as f:
        for artifact in sorted((wheel, sdist)):
            f.write(f'{hashlib.sha256(artifact.read_bytes()).hexdigest()}  {artifact.name}\n')
    print('Distribution identity, contents and SHA-256 validated.')


if __name__ == '__main__':
    main()
