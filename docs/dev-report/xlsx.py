"""Test cases as Excel. Usage: python3 docs/dev-report/xlsx.py <gotest-pg.json> <gotest-nopg.json> <windows-ci.log> <ci-run-url> <commit> <out.xlsx>"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tests as T
from manual_tests import TESTS as MANUAL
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

HEAD = ['ID', 'Level', 'Module / area', 'Test case', 'What the test does', 'Expected result', 'Result (Linux)', 'Result (Windows)', 'Evidence / link']
rows = []
for i, t in enumerate(gt, 1):
    k = (t['pkg'], t['name'])
    exp = 'All assertions hold. Fails with one of:\n' + '\n'.join('- ' + g for g in t['guards'][:8]) if t['guards'] else 'All assertions hold'
    rows.append([f'UT-{i:03d}', 'Automated (Go)', MODULE.get(t['pkg'], t['pkg']), t['name'], t['doc'] or t['name'][4:], exp,
                 rp.get(k, 'NOT TESTED'), rn.get(k, 'NOT TESTED'), GO_URL + t['file']])
for i, r in enumerate(smoke, 1):
    rows.append([f'WC-{i:03d}', 'Windows CI', 'Install / enforce / uninstall', r['check'], 'packaging/ci/windows-smoke.ps1 on Windows Server 2025',
                 'Actual: ' + r['detail'][:500], '', r['result'], runurl])

def hdr_row(ws, row, cols):
    for c, h in enumerate(cols, 1):
        x = ws.cell(row, c, h); x.font = Font(bold=True, color='FFFFFF'); x.fill = PatternFill('solid', fgColor=NAVY)
        x.alignment = Alignment(vertical='center', wrap_text=True); x.border = Border(bottom=Side(style='medium', color=TEAL))
    ws.row_dimensions[row].height = 30

def page_setup(ws, title_rows, name):
    ws.print_title_rows = title_rows; ws.page_setup.orientation = 'landscape'; ws.page_setup.fitToWidth = 1; ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.oddFooter.left.text = 'ENFORIX by AMETECS · ' + name + ' · Confidential'; ws.oddFooter.right.text = 'Page &P of &N'

wb = Workbook()
# ================= sheet 1: manual tests for the tester team
m = wb.active; m.title = 'Manual Tests (fill this)'
logo = Image(T.ROOT + '/assets/brand/ENFORIX_Logo.png'); logo.height, logo.width = 44, int(44 * logo.width / logo.height); m.add_image(logo, 'A1')
m.row_dimensions[1].height = 36
m['C1'] = 'ENFORIX 0.1.0 · Manual test sheet for the tester team'; m['C1'].font = Font(size=15, bold=True, color=NAVY)
m['C2'] = ('How to use: do the tests in order on a TEST laptop (Windows 10/11 Pro, Enterprise or Education, 64-bit). Follow the numbered steps, compare with '
           '"What you should see", then pick PASS / FAIL / BLOCKED / NOT RUN in the Result column and fill Tester and Date. For every FAIL write what you saw in '
           'Remarks, take a screenshot, and attach the diagnostics zip (test M-30). Tests M-18 to M-25 block USB and websites: do them only on the test laptop.')
m['C2'].alignment = Alignment(wrap_text=True, vertical='top'); m['C2'].font = Font(size=10, color='1F2D3D'); m.merge_cells('C2:I2'); m.row_dimensions[2].height = 62
MH = ['Test ID', 'Area', 'Test', 'Steps (do exactly this)', 'What you should see', 'Result', 'Tester', 'Date', 'Remarks / screenshot name']
hdr_row(m, 4, MH)
first = 5
for t in MANUAL:
    m.append(list(t) + ['', '', '', ''])
    r = m.max_row
    for c in m[r]:
        c.alignment = Alignment(vertical='top', wrap_text=True); c.border = Border(bottom=thin, right=thin)
    m[f'A{r}'].font = Font(bold=True, color=NAVY)
    m[f'F{r}'].fill = PatternFill('solid', fgColor='FFF8E1')
    m.row_dimensions[r].height = max(45, 15 * (t[3].count('\n') + 1) + 10)
last = m.max_row
dv = DataValidation(type='list', formula1='"PASS,FAIL,BLOCKED,NOT RUN"', allow_blank=True, showErrorMessage=True,
                    errorTitle='Result', error='Choose PASS, FAIL, BLOCKED or NOT RUN', promptTitle='Result', prompt='Pick from the list')
m.add_data_validation(dv); dv.add(f'F{first}:F{last}')
dvd = DataValidation(type='date', allow_blank=True); m.add_data_validation(dvd); dvd.add(f'H{first}:H{last}')
from openpyxl.formatting.rule import CellIsRule
for v, col in (('PASS', 'C6EFCE'), ('FAIL', 'FFC7CE'), ('BLOCKED', 'FFEB9C'), ('NOT RUN', 'E5E7EB')):
    m.conditional_formatting.add(f'F{first}:F{last}', CellIsRule(operator='equal', formula=[f'"{v}"'], fill=PatternFill('solid', fgColor=col)))
for c in range(first, last + 1): m[f'H{c}'].number_format = 'DD-MMM-YYYY'
for col, wd in zip('ABCDEFGHI', [9, 16, 28, 62, 50, 12, 14, 13, 34]): m.column_dimensions[col].width = wd
m.freeze_panes = f'D{first}'; m.auto_filter.ref = f'A4:I{last}'
page_setup(m, '4:4', 'Manual tests')
# tally
t0 = last + 2
m.cell(t0, 3, 'Tally (updates automatically)').font = Font(bold=True, color=NAVY)
for i, v in enumerate(['PASS', 'FAIL', 'BLOCKED', 'NOT RUN']):
    m.cell(t0 + 1 + i, 3, v); m.cell(t0 + 1 + i, 4, f'=COUNTIF(F{first}:F{last},"{v}")')
m.cell(t0 + 5, 3, 'Not filled yet'); m.cell(t0 + 5, 4, f'=COUNTBLANK(F{first}:F{last})')

# ================= sheet 2: automated reference
w = wb.create_sheet('Automated results (reference)')
w['A1'] = 'REFERENCE ONLY - NOT FOR TESTERS. These tests were already run automatically (Go unit tests on Linux, and the Windows CI on a Windows Server 2025 machine). Nothing to fill in here.'
w['A1'].font = Font(bold=True, color='B91C1C'); w.merge_cells('A1:I1')
w['A2'] = f'Code version: commit {commit} · Windows CI run: {runurl}'; w['A2'].font = Font(size=9, color='64748B'); w.merge_cells('A2:I2')
hdr_row(w, 3, HEAD)
for r in rows:
    w.append(r)
    row = w.max_row
    for c in w[row]:
        c.alignment = Alignment(vertical='top', wrap_text=True); c.border = Border(bottom=thin)
    for col in 'GH':
        v = w[f'{col}{row}'].value
        if v in FILL: w[f'{col}{row}'].fill = PatternFill('solid', fgColor=FILL[v])
    if r[8]: w[f'I{row}'].hyperlink = r[8]; w[f'I{row}'].font = Font(color='1D4ED8', underline='single')
for col, wd in zip('ABCDEFGHI', [9, 16, 20, 30, 45, 55, 12, 14, 30]): w.column_dimensions[col].width = wd
w.freeze_panes = 'B4'; w.auto_filter.ref = f'A3:I{w.max_row}'
page_setup(w, '3:3', 'Automated results')
n = w.max_row
w.protection.sheet = True  # read-only reference (no password; Review > Unprotect to edit)
w.protection.autoFilter = False; w.protection.sort = False

# ================= sheet 3: summary
s = wb.create_sheet('Summary'); s.sheet_view.showGridLines = False
s['B2'] = 'ENFORIX 0.1.0 · Test summary'; s['B2'].font = Font(size=16, bold=True, color=NAVY)
s['B3'] = 'Ametecs India Private Limited · Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India · enforix.in · ametecsindia.com'
s['B3'].font = Font(size=9, color='64748B')
s['B4'] = 'Rule: a result is PASS only if the test actually ran and passed.'; s['B4'].font = Font(size=9, italic=True, color=NAVY)
cols = ['Level', 'Cases', 'PASS', 'FAIL', 'SKIP / BLOCKED', 'NOT RUN / not filled']
for c, h in enumerate(cols, 2):
    x = s.cell(6, c, h); x.font = Font(bold=True, color='FFFFFF'); x.fill = PatternFill('solid', fgColor=NAVY)
A = "'Automated results (reference)'"; M = "'Manual Tests (fill this)'"
lv = [('Automated Go tests, Linux + PostgreSQL', 'UT-', 'G'), ('Automated Go tests, Windows Server 2025 CI', 'UT-', 'H'), ('Windows CI install/enforce/uninstall checks', 'WC-', 'H')]
for r, (name, pre, col) in enumerate(lv, 7):
    s.cell(r, 2, name); s.cell(r, 3, f'=COUNTIF({A}!A4:A{n},"{pre}*")')
    for c, st in enumerate(['PASS', 'FAIL', 'SKIP'], 4): s.cell(r, c, f'=COUNTIFS({A}!A4:A{n},"{pre}*",{A}!{col}4:{col}{n},"{st}")')
    s.cell(r, 7, f'=COUNTIFS({A}!A4:A{n},"{pre}*",{A}!{col}4:{col}{n},"NOT TESTED")')
r = 10; s.cell(r, 2, 'Manual tests on Windows 10/11 laptop (tester team)'); s.cell(r, 3, len(MANUAL))
for c, st in enumerate(['PASS', 'FAIL', 'BLOCKED'], 4): s.cell(r, c, f'=COUNTIF({M}!F{first}:F{last},"{st}")')
s.cell(r, 7, f'=COUNTIF({M}!F{first}:F{last},"NOT RUN")+COUNTBLANK({M}!F{first}:F{last})')
s.column_dimensions['A'].width = 3; s.column_dimensions['B'].width = 50
for c in 'CDEFG': s.column_dimensions[c].width = 16
s.page_setup.orientation = 'landscape'
wb.active = 0
wb.save(out)
print('ok manual', len(MANUAL), 'auto', len(rows))
