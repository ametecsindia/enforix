# Plain text -> minimal RTF for the MSI ScrollableText control.
import sys
src = open(sys.argv[1], encoding='utf-8').read().strip().split('\n\n')
esc = lambda s: s.replace('\\', '\\\\').replace('{', '\\{').replace('}', '\\}')
out = [r'{\rtf1\ansi\deff0{\fonttbl{\f0\fswiss Segoe UI;}}{\colortbl;\red16\green42\blue67;}\viewkind4\uc1\f0\fs16']
for i, p in enumerate(src):
    p = esc(p.replace('\n', ' '))
    out.append((r'\cf1\b\fs20 ' + p + r'\b0\fs16\cf0' if i == 0 else p) + r'\par\par')
out.append('}')
open(sys.argv[2], 'w', encoding='ascii', errors='replace').write('\n'.join(out))
