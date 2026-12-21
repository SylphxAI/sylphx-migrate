"""Allow only this self-contained Lake package and a small Lean source dialect."""
import json
from pathlib import Path
import re
import sys
import tomllib


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), 'duplicate JSON key')
    return dict(pairs)


def code(source):
    # Reject block comments, character literals, escaped quotes, raw strings
    # and interpolation rather than risk interpreting a different language.
    out = []
    for line in source.splitlines():
        i = 0
        while i < len(line):
            if line.startswith('--', i):
                break
            require(not line.startswith('/-', i), 'block comment')
            if line[i] == '"':
                require(i == 0 or line[i-1] in ' [,(=:', 'string prefix')
                end = line.find('"', i + 1)
                require(end > i and chr(92) not in line[i:end], 'complex string')
                i = end + 1
                out.append(' ')
            else:
                require(line[i] not in "'«»", 'quoted identifier or character')
                out.append(line[i])
                i += 1
        out.append(chr(10))
    return ''.join(out)


for path in Path('.').rglob('*'):
    require(not path.is_symlink(), f'symlink: {path}')
    if '.lake' not in path.parts:
        require(str(path) in {'Kernel.lean', 'Proofs.lean', 'OracleMain.lean', 'lean-toolchain',
                               'lakefile.toml', 'lake-manifest.json', 'verify.sh', 'audit.py',
                               '.gitignore', 'README.md'}, f'unexpected file: {path}')
require(Path('lean-toolchain').read_text().strip() == 'leanprover/lean4:v4.37.1', 'toolchain')
require(tomllib.loads(Path('lakefile.toml').read_text()) == {
    'name': 'migrate-oracle', 'version': '0.1.0', 'defaultTargets': ['Proofs', 'migrate-oracle'],
    'lean_lib': [{'name': 'Proofs', 'roots': ['Kernel', 'Proofs']}],
    'lean_exe': [{'name': 'migrate-oracle', 'root': 'OracleMain'}]}, 'Lake config')
require(json.loads(Path('lake-manifest.json').read_text(), object_pairs_hook=unique) == {
    'version': '1.3.0', 'packagesDir': '.lake/packages', 'packages': [],
    'name': '«migrate-oracle»', 'lakeDir': '.lake', 'fixedToolchain': False}, 'manifest')

names, probes = [], []
for module, imports in [('Kernel', ['Std']), ('Proofs', ['Kernel']),
                        ('OracleMain', ['Kernel'])]:
    text = code(Path(module + '.lean').read_text())
    tokens = re.findall('[A-Za-z_][A-Za-z_0-9]*', text)
    forbidden = set('''sorry sorryAx admit native_decide axiom unsafe partial opaque extern
        implemented_by dbg_trace meta macro syntax notation elab elab_rules macro_rules
        run_cmd run_tac run_elab run_meta initialize builtin_initialize addDecl set_option
        csimp lemma example namespace private'''.split())
    if module != 'OracleMain':
        forbidden.update(['Lean', 'Lake', 'IO'])
    require(not forbidden.intersection(tokens), f'forbidden token: {module}')
    require(tokens.count('import') == len(imports) and
            [s[7:] for s in text.splitlines() if s.startswith('import ')] == imports, 'imports')
    decl = re.findall('^theorem ([A-Za-z0-9_]+) ', text, re.M)
    audit = re.findall('^#print axioms ([A-Za-z0-9_]+)$', text, re.M)
    require(len(decl) == tokens.count('theorem') and len(audit) == text.count('#'), 'declarations')
    names.extend(decl)
    probes.extend(audit)
require(names and sorted(names) == sorted(probes) == sorted(set(names)), 'probe mismatch')
if len(sys.argv) == 2:
    log = Path(sys.argv[1]).read_text()
    require('warning:' not in log and 'sorryAx' not in log, 'Lean warning')
    seen = []
    for line in log.splitlines():
        if 'depends on axioms:' in line or 'does not depend on any axioms' in line:
            seen.append(line.split("'")[1])
            if 'depends on axioms:' in line:
                axioms = line.split('depends on axioms: [')[1].removesuffix(']').split(', ')
                require(set(axioms) <= {'propext', 'Classical.choice', 'Quot.sound'}, line)
    require(sorted(names) == sorted(seen), 'incomplete or duplicated compiler results')
    print(f'{len(names)} proofs audited, standard axioms only')
