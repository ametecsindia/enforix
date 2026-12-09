"""Test cases as Excel. Usage: python3 docs/dev-report/xlsx.py <gotest-pg.json> <gotest-nopg.json> <windows-ci.log> <ci-run-url> <commit> <out.xlsx>"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tests as T
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.drawing.image import Image
from openpyxl.worksheet.datavalidation import DataValidation

pg, nopg, cilog, runurl, commit, out = sys.argv[1:7]
MODULE = {'pkg/agent': 'Endpoint agent', 'pkg/consolidator': 'Audit Consolidator', 'pkg/devkey': 'Device identity', 'pkg/diag': 'Support diagnostics',
          'pkg/engine': 'Enforcement engine', 'pkg/hwid': 'Hardware ID / trials', 'pkg/licence': 'Licence verification', 'pkg/policy': 'Policy model',
          'pkg/posture': 'Windows posture', 'pkg/sign': 'Signing', 'pkg/store': 'Tamper-evident log', 'pkg/update': 'Signed updates',
          'server/central': 'ENFORIX Central', 'server/licensing': 'Licence Manager', 'server/portal': 'Customer Portal', 'tests/e2e': 'End-to-end'}
NAVY, TEAL = '102A43', '24C7AD'
FILL = {'PASS': 'C6EFCE', 'FAIL': 'FFC7CE', 'SKIP': 'E5E7EB', 'NOT TESTED': 'F1F5F9'}
thin = Side(style='thin', color='CBD5E1')

gt = T.go_tests(); rp, rn = T.results(pg), T.results(nopg)
smoke = T.smoke(cilog); manual = T.checklist(T.ROOT + '/docs/windows-test/checklist.html')
GO_URL = 'https://github.com/ametecsindia/enforix/blob/' + commit + '/'

HEAD = ['ID', 'Level', 'Module / area', 'Test case', 'Description / steps', 'Expected result', 'Result (Linux)', 'Result (Windows)',
        'Evidence / link', 'Tester', 'Date', 'Remarks']
rows = []
for i, t in enumerate(gt, 1):
    k = (t['pkg'], t['name'])
    exp = 'All assertions hold. Fails with one of:\n' + '\n'.join('- ' + g for g in t['guards'][:8]) if t['guards'] else 'All assertions hold'
    rows.append([f'UT-{i:03d}', 'Automated (Go)', MODULE.get(t['pkg'], t['pkg']), t['name'], t['doc'] or t['name'][4:], exp,
                 rp.get(k, 'NOT TESTED'), rn.get(k, 'NOT TESTED'), GO_URL + t['file']])
for i, r in enumerate(smoke, 1):
    rows.append([f'WC-{i:03d}', 'Windows CI', 'Install / enforce / uninstall', r['check'], 'packaging/ci/windows-smoke.ps1 on Windows Server 2025',
                 'Actual: ' + r['detail'][:500], '', r['result'], runurl])
for r in manual:
    rows.append([f'MW-{r["id"]}', 'Manual (Win 10/11)', r['section'], r['step'][:80], r['step'], r['expected'], '', 'NOT TESTED', ''])

wb = Workbook()
# ---- summary
s = wb.active; s.title = 'Summary'; s.sheet_view.showGridLines = False
logo = Image(T.ROOT + '/assets/brand/ENFORIX_Logo.png'); logo.height, logo.width = 60, int(60 * logo.width / logo.height); s.add_image(logo, 'B2')
s['B6'] = 'ENFORIX 0.1.0 · Test Case Specification and Results'; s['B6'].font = Font(size=16, bold=True, color=NAVY)
s['B7'] = 'Ametecs India Private Limited · Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India · enforix.in · ametecsindia.com'
s['B7'].font = Font(size=9, color='64748B')
s['B8'] = f'Code version: commit {commit}   ·   Windows CI run: {runurl}'; s['B8'].font = Font(size=9, color='64748B')
s['B9'] = 'Rule: a result is PASS only if the test actually ran and passed. Anything not run is NOT TESTED.'; s['B9'].font = Font(size=9, italic=True, color=NAVY)
hdr = ['Level', 'ID prefix', 'Cases', 'PASS', 'FAIL', 'SKIP', 'NOT TESTED']
for c, h in enumerate(hdr, 2):
    x = s.cell(11, c, h); x.font = Font(bold=True, color='FFFFFF'); x.fill = PatternFill('solid', fgColor=NAVY)
n = len(rows) + 1
lv = [('Automated Go tests, Linux + PostgreSQL', 'UT-', 'G'), ('Automated Go tests, Windows Server 2025 CI', 'UT-', 'H'),
      ('Windows CI install/enforce/uninstall checks', 'WC-', 'H'), ('Manual Windows 10/11 tests (team to fill)', 'MW-', 'H')]
for r, (name, pre, col) in enumerate(lv, 12):
    s.cell(r, 2, name); s.cell(r, 3, pre)
    s.cell(r, 4, f'=COUNTIF(\'Test cases\'!A2:A{n},"{pre}*")')
    for c, st in enumerate(['PASS', 'FAIL', 'SKIP', 'NOT TESTED'], 5):
        s.cell(r, c, f'=COUNTIFS(\'Test cases\'!A2:A{n},"{pre}*",\'Test cases\'!{col}2:{col}{n},"{st}")')
s['B17'] = 'Manual testers: set Result (Windows) to PASS / FAIL / BLOCKED on the Test cases sheet and fill Tester, Date and Remarks (attach the diagnostics zip for every FAIL).'
s['B17'].font = Font(size=9, color='64748B')
s.page_setup.orientation = 'landscape'; s.sheet_properties.pageSetUpPr.fitToPage = True; s.page_setup.fitToHeight = 0
s.column_dimensions['A'].width = 3; s.column_dimensions['B'].width = 46
for c in 'CDEFGH': s.column_dimensions[c].width = 12
# ---- cases
w = wb.create_sheet('Test cases')
w.append(HEAD)
for c in w[1]:
    c.font = Font(bold=True, color='FFFFFF'); c.fill = PatternFill('solid', fgColor=NAVY); c.alignment = Alignment(vertical='center', wrap_text=True)
    c.border = Border(bottom=Side(style='medium', color=TEAL))
for r in rows:
    w.append(r + ['', '', ''])
    row = w.max_row
    for c in w[row]:
        c.alignment = Alignment(vertical='top', wrap_text=True); c.border = Border(bottom=thin)
    for col in 'GH':
        v = w[f'{col}{row}'].value
        if v in FILL: w[f'{col}{row}'].fill = PatternFill('solid', fgColor=FILL[v])
    if r[8]: w[f'I{row}'].hyperlink = r[8]; w[f'I{row}'].font = Font(color='1D4ED8', underline='single')
for col, wd in zip('ABCDEFGHIJKL', [9, 16, 20, 30, 45, 55, 12, 14, 30, 14, 12, 30]): w.column_dimensions[col].width = wd
w.freeze_panes = 'B2'; w.auto_filter.ref = f'A1:L{w.max_row}'; w.row_dimensions[1].height = 30
dv = DataValidation(type='list', formula1='"PASS,FAIL,BLOCKED,NOT TESTED"', allow_blank=True); w.add_data_validation(dv)
dv.add(f'H{len(gt) + len(smoke) + 2}:H{w.max_row}')
w.print_title_rows = '1:1'; w.page_setup.orientation = 'landscape'; w.page_setup.fitToWidth = 1; w.page_setup.fitToHeight = 0
w.sheet_properties.pageSetUpPr.fitToPage = True
w.oddFooter.left.text = 'ENFORIX by AMETECS · Test Cases · Confidential'; w.oddFooter.right.text = 'Page &P of &N'
wb.save(out)
print('ok', len(rows), len(gt), len(smoke), len(manual))
