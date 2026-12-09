"""Collects real test data for the test-case document (no invented results).
Inputs: go test -json output with PostgreSQL (Linux) and without (= what runs on the Windows runner),
the Windows CI smoke log, and the manual Windows checklist."""
import json, re, glob, html, os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def results(path):
    r = {}
    for l in open(path):
        e = json.loads(l)
        if e.get('Test') and '/' not in e['Test'] and e['Action'] in ('pass', 'fail', 'skip'):
            r[(e['Package'].replace('enforix.in/enforix/', ''), e['Test'])] = e['Action'].upper()
    return r

def go_tests():
    out = []
    for f in sorted(glob.glob(ROOT + '/**/*_test.go', recursive=True)):
        src = open(f).read()
        pkg = os.path.relpath(os.path.dirname(f), ROOT)
        for m in re.finditer(r'((?://[^\n]*\n)*)func (Test\w+)\(t \*testing\.T\) \{', src):
            doc = ' '.join(l.strip()[2:].strip() for l in m.group(1).splitlines())
            body = src[m.end():]
            nxt = re.search(r'\nfunc ', body)
            body = body[:nxt.start()] if nxt else body
            guards = []
            for g in re.findall(r't\.(?:Fatalf?|Errorf?)\("((?:[^"\\]|\\.)*)"', body):
                g = re.sub(r'%[-+#0-9.]*[a-zA-Z]', '…', g).replace('\\n', ' ').strip(' :…')
                if g and g not in guards and not g.startswith('command failed'):
                    guards.append(g)
            out.append(dict(pkg=pkg, name=m.group(2), file=os.path.relpath(f, ROOT), doc=doc, guards=guards))
    return out

def smoke(path):
    rows = []
    for l in open(path):
        m = re.match(r'^\S+Z (PASS|FAIL|SKIP)  (.+?)  (.*)$', l.rstrip('\n'))
        if m:
            rows.append(dict(result=m.group(1), check=m.group(2), detail=m.group(3)))
    return rows

def checklist(path):
    s = open(path).read()
    rows, section = [], ''
    for part in re.split(r'(<h2>[^<]*)', s):
        if part.startswith('<h2>'):
            section = html.unescape(part[4:]).strip()
            continue
        for tr in re.findall(r'<tr><td class="id">(.*?)</td><td>(.*?)</td><td class="ev">(.*?)</td>', part):
            rows.append(dict(section=section, id=tr[0], step=re.sub('<[^>]+>', '', html.unescape(tr[1])), expected=re.sub('<[^>]+>', '', html.unescape(tr[2]))))
    return rows
