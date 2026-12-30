#!/usr/bin/env python3
"""Strip C comments (keeping line numbering) so a pattern grep counts
only real code, never prose about the code."""
import sys

def strip(text):
    out = []
    i = 0
    n = len(text)
    state = 'code'
    while i < n:
        c = text[i]
        if state == 'code':
            if text.startswith('/*', i):
                state = 'block'; i += 2; continue
            if text.startswith('//', i):
                state = 'line'; i += 2; continue
            if c == '"':
                state = 'str'; out.append(c); i += 1; continue
            if c == "'":
                state = 'chr'; out.append(c); i += 1; continue
            out.append(c); i += 1; continue
        if state == 'block':
            if text.startswith('*/', i):
                state = 'code'; i += 2; continue
            out.append('\n' if c == '\n' else ' '); i += 1; continue
        if state == 'line':
            if c == '\n':
                state = 'code'; out.append(c)
            i += 1; continue
        if state in ('str', 'chr'):
            out.append(c)
            if c == '\\':
                if i + 1 < n: out.append(text[i + 1]); i += 2; continue
            elif (state == 'str' and c == '"') or (state == 'chr' and c == "'"):
                state = 'code'
            i += 1; continue
    return ''.join(out)

for path in sys.argv[1:]:
    with open(path, encoding='utf-8', errors='surrogateescape') as f:
        sys.stdout.write(strip(f.read()))
