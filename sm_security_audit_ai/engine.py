import ast
import csv
import io
import os
import re
import stat
from collections import Counter
from pathlib import Path

from lxml import etree


CHECKS = (
    ('missing_acl', 'Missing ACLs', 'high', 'Review access permissions for concrete models. Transient models also need appropriate permissions.'),
    ('missing_rule', 'Missing Record Rules', 'low', 'Confirm whether records require company or ownership isolation. Missing rules may be intentional.'),
    ('open_rule', 'Overly Permissive Record Rule', 'medium', 'Review unrestricted access domains and their intended user groups.'),
    ('public_method', 'Public Method Exposure', 'medium', 'Review RPC entry points for authorization, record access and untrusted arguments. Never add sudo() as a generic fix.'),
    ('xss', 'XSS Risk', 'high', 'Review unescaped QWeb output and untrusted markup. Use escaped output appropriate to the installed Odoo version.'),
    ('setattr', 'Unsafe Set Attribute Access', 'medium', 'Allowlist writable attribute names and enforce record permissions.'),
    ('getattr', 'Unsafe Get Attribute Access', 'medium', 'Allowlist readable attribute names. Block private and privileged attributes.'),
    ('eval', 'Unsafe Eval Usage', 'high', 'Avoid executing untrusted expressions. Parse structured data or use an explicit allowlist.'),
    ('sanitize', 'Sanitization Misuse', 'high', 'Review disabled HTML sanitization and Markup built from dynamic content.'),
    ('sql_injection', 'SQL Injection', 'high', 'Pass values separately as bound parameters. Use trusted SQL identifiers for dynamic identifiers.'),
    ('direct_sql', 'Direct SQL Bypass', 'medium', 'Review raw SQL writes for access checks, cache invalidation and business invariants.'),
    ('orm_bypass', 'ORM Bypass (Raw SQL)', 'low', 'Review raw SQL for access controls and record rules. Parameterization alone does not enforce ORM permissions.'),
)
CHECK_MAP = {row[0]: row for row in CHECKS}
SECRET = re.compile(r'(?i)((?:[\w.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization)[\w.-]*)["\']?\s*[=:]\s*)(["\'])(.*?)(\2)')
TOKEN = re.compile(r'AIza[\w-]{20,}|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b|(?i:Bearer)\s+[A-Za-z0-9_.-]{10,}')


def redact(text):
    value = SECRET.sub(lambda m: m[1] + m[2] + '[REDACTED]' + m[4], str(text))
    value = TOKEN.sub('[REDACTED]', value)
    value = re.sub(r'(?i)([a-z]+://)[^\s/@:]+:[^\s/@]+@', r'\1[REDACTED]@', value)
    value = re.sub(r'-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)', lambda m: '[REDACTED PRIVATE KEY]' + '\n' * m[0].count('\n'), value, flags=re.S)
    return value


def csv_cell(value):
    text = redact(value or '')
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@', '\t', '\r')) else text


def call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return call_name(node.value) + '.' + node.attr
    return ''


class Scanner:
    def __init__(self, enabled=None, max_files=2500, max_bytes=20_000_000, max_file_bytes=500_000, max_findings=2000):
        self.enabled = set(CHECK_MAP if enabled is None else enabled)
        self.max_files = max_files
        self.max_bytes = max_bytes
        self.max_file_bytes = max_file_bytes
        self.max_findings = max_findings
        self.issues = []
        self.warnings = []
        self.files = 0
        self.bytes = 0
        self.models = {}
        self.acls = set()
        self.rules = set()
        self.seen = set()

    def warn(self, module, path, reason):
        if len(self.warnings) < 100:
            self.warnings.append(f'{module}/{path}: {reason}')

    def add(self, code, module, path, line, text, model=''):
        key = (code, module, path, line)
        if code not in self.enabled or key in self.seen:
            return
        self.seen.add(key)
        if len(self.issues) >= self.max_findings:
            self.warn(module, path, 'Finding limit reached; remaining findings omitted.')
            return
        lines = redact(text).splitlines()
        snippet = '\n'.join(f'{i + 1}: {lines[i]}' for i in range(max(0, line - 2), min(len(lines), line + 1)))
        self.issues.append(dict(code=code, module=module, file=path, line=max(1, line), snippet=redact(snippet)[:2500], model=model))

    def scan(self, modules):
        for module, folder in modules:
            root = Path(folder).resolve(strict=True)
            for path in self.paths(root, module):
                rel = path.relative_to(root).as_posix()
                try:
                    if not path.resolve(strict=True).is_relative_to(root):
                        self.warn(module, rel, 'Path escapes addon directory.'); continue
                    size = path.stat().st_size
                    if size > self.max_file_bytes:
                        self.warn(module, rel, 'File exceeds size limit.'); continue
                    if self.files >= self.max_files or self.bytes + size > self.max_bytes:
                        self.warn(module, rel, 'Scan resource limit reached.'); break
                    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(descriptor, 'rb') as handle:
                        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                            self.warn(module, rel, 'Non-regular file skipped.'); continue
                        raw = handle.read(self.max_file_bytes + 1)
                    if len(raw) > self.max_file_bytes or self.bytes + len(raw) > self.max_bytes:
                        self.warn(module, rel, 'File changed or exceeds size limit.'); continue
                    text = raw.decode('utf-8-sig')
                    self.files += 1
                    self.bytes += len(raw)
                    if path.suffix.lower() == '.py':
                        self.python(module, rel, text)
                    elif path.suffix.lower() == '.xml':
                        self.xml(module, rel, text)
                    elif path.suffix.lower() == '.csv':
                        self.acl_csv(module, rel, text)
                    elif path.suffix.lower() == '.sql':
                        for i, line in enumerate(text.splitlines(), 1):
                            if re.search(r'\b(?:SELECT|INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b', line, re.I):
                                self.add('orm_bypass', module, rel, i, text)
                                if re.search(r'\b(?:INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b', line, re.I):
                                    self.add('direct_sql', module, rel, i, text)
                except (OSError, UnicodeError, SyntaxError, RecursionError, etree.XMLSyntaxError, csv.Error, ValueError):
                    self.warn(module, rel, 'Unable to parse or read file; manual review required.')
        for (module, model), (path, line, text) in self.models.items():
            alias = module + '.model_' + model.replace('.', '_')
            if (module, model) not in self.acls and alias not in self.acls:
                self.add('missing_acl', module, path, line, text, model)
            if (module, model) not in self.rules and alias not in self.rules:
                self.add('missing_rule', module, path, line, text, model)
        return dict(issues=self.issues, warnings=self.warnings, files=self.files, bytes=self.bytes, counts=dict(Counter(i['code'] for i in self.issues)))

    def paths(self, root, module):
        stack = [root]
        entries = 0
        while stack:
            folder = stack.pop()
            try:
                children = sorted(folder.iterdir())
            except OSError:
                self.warn(module, folder.relative_to(root), 'Unable to list directory.'); continue
            for path in children:
                entries += 1
                if entries > self.max_files * 10:
                    self.warn(module, '.', 'Directory entry limit reached.'); return
                if path.is_symlink():
                    self.warn(module, path.relative_to(root), 'Symbolic link skipped.'); continue
                if path.is_dir():
                    if path.name not in {'.git', '__pycache__', 'node_modules', 'i18n'} and path.relative_to(root).as_posix() != 'static/description':
                        stack.append(path)
                elif path.is_file() and path.suffix.lower() in {'.py', '.xml', '.csv', '.sql'}:
                    yield path

    def python(self, module, path, text):
        tree = ast.parse(text)
        first_issue = len(self.issues)
        model_ranges = []
        assignments = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assignments.setdefault(target.id, []).append(node.value)
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            attrs = {n.targets[0].id: n.value for n in cls.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)}
            model = attrs.get('_name')
            identity = model or attrs.get('_inherit')
            if isinstance(identity, ast.Constant) and isinstance(identity.value, str):
                model_ranges.append((cls.lineno, cls.end_lineno, identity.value))
            bases = [call_name(b) for b in cls.bases]
            if isinstance(model, ast.Constant) and isinstance(model.value, str) and any(b.endswith(('.Model', '.TransientModel')) for b in bases):
                self.models[(module, model.value)] = (path, model.lineno, text)
            for method in (n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
                if not method.name.startswith('_') and any(b.endswith(('.Model', '.TransientModel')) for b in bases):
                    self.add('public_method', module, path, method.lineno, text, model.value if isinstance(model, ast.Constant) and isinstance(model.value, str) else '')
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node.func)
            short = name.rsplit('.', 1)[-1]
            if short in ('eval', 'exec', 'safe_eval'):
                self.add('eval', module, path, node.lineno, text)
            if short in ('getattr', 'setattr') and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
                self.add(short, module, path, node.lineno, text)
            if short == 'Markup' and node.args and not isinstance(node.args[0], ast.Constant):
                self.add('sanitize', module, path, node.lineno, text)
            if name.endswith('.Html') and any(k.arg == 'sanitize' and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
                self.add('sanitize', module, path, node.lineno, text)
            if short in ('execute', 'executemany') and isinstance(node.func, ast.Attribute) and (name.endswith(('.cr.' + short, '._cr.' + short)) or call_name(node.func.value) in ('cr', 'cursor')):
                self.add('orm_bypass', module, path, node.lineno, text)
                query = node.args[0] if node.args else None
                expressions = [query] + (assignments.get(query.id, []) if isinstance(query, ast.Name) else [])
                dynamic = any(isinstance(q, (ast.JoinedStr, ast.BinOp)) or isinstance(q, ast.Call) and call_name(q.func).endswith(('.format', '.join')) for q in expressions)
                if dynamic:
                    self.add('sql_injection', module, path, node.lineno, text)
                if isinstance(query, ast.Constant) and isinstance(query.value, str) and re.search(r'\b(?:INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b', query.value, re.I):
                    self.add('direct_sql', module, path, node.lineno, text)
        for issue in self.issues[first_issue:]:
            if not issue['model']:
                for start, end, model in model_ranges:
                    if start <= issue['line'] <= end:
                        issue['model'] = model

    def xml(self, module, path, text):
        if '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
            self.warn(module, path, 'DTD or entity declarations skipped.'); return
        root = etree.fromstring(text.encode(), parser=etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, recover=False))
        for node in root.iter():
            if not isinstance(node.tag, str):
                continue
            if 't-raw' in node.attrib or 't-out' in node.attrib and ('Markup(' in node.attrib['t-out'] or '__html__' in node.attrib['t-out']):
                self.add('xss', module, path, node.sourceline or 1, text)
            if node.tag != 'record':
                continue
            kind = node.get('model')
            values = {f.get('name'): f for f in node.findall('field')}
            model = values.get('model_id')
            ref = model.get('ref', '') if model is not None else ''
            literal = (model.text or '').strip() if model is not None else ''
            target = ref if '.' in ref else module + '.' + ref
            if kind in ('ir.model.access', 'ir.access'):
                if ref:
                    self.acls.add(target)
                elif literal:
                    self.acls.add((module, literal))
            if kind == 'ir.rule' or kind == 'ir.access':
                domain = values.get('domain_force') if kind == 'ir.rule' else values.get('domain')
                if domain is not None:
                    self.rules.add(target) if ref else self.rules.add((module, literal))
                    expr = re.sub(r'\s', '', domain.text or domain.get('eval', ''))
                    if expr in ('[]', '[(1,"=",1)]', "[(1,'=',1)]", 'True'):
                        self.add('open_rule', module, path, domain.sourceline or 1, text)

    def acl_csv(self, module, path, text):
        if Path(path).name not in ('ir.model.access.csv', 'ir.access.csv'):
            return
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            ref = row.get('model_id:id') or row.get('model_id/id')
            literal = row.get('model_id')
            if ref:
                self.acls.add(ref if '.' in ref else module + '.' + ref)
            elif literal:
                self.acls.add((module, literal))
            if row.get('domain'):
                self.rules.add(ref if ref and '.' in ref else module + '.' + ref) if ref else self.rules.add((module, literal))
                if re.sub(r'\s', '', row['domain']) in ('[]', '[(1,"=",1)]', "[(1,'=',1)]", 'True'):
                    self.add('open_rule', module, path, reader.line_num, text)
