from docx import Document
from docx.shared import Pt, RGBColor, Inches, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import os

doc = Document()

# ── Page margins ──────────────────────────────────────────────────────────────
for section in doc.sections:
    section.top_margin    = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin   = Cm(2.5)
    section.right_margin  = Cm(2.5)

# ── Colour palette ────────────────────────────────────────────────────────────
NAVY    = RGBColor(0x0D, 0x1B, 0x3E)
BLUE    = RGBColor(0x1A, 0x6B, 0xC4)
RED     = RGBColor(0xCC, 0x00, 0x00)
GREEN   = RGBColor(0x1A, 0x7A, 0x3C)
GRAY    = RGBColor(0x44, 0x44, 0x44)
LGRAY   = RGBColor(0x80, 0x80, 0x80)
WHITE   = RGBColor(0xFF, 0xFF, 0xFF)
YELLOW  = RGBColor(0xFF, 0xD7, 0x00)

# ── Helper: shade a table cell ────────────────────────────────────────────────
def shade_cell(cell, hex_color):
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement('w:shd')
    shd.set(qn('w:val'),   'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'),  hex_color)
    tcPr.append(shd)

# ── Helper: add a styled paragraph ───────────────────────────────────────────
def add_para(text, bold=False, italic=False, size=11, color=GRAY,
             align=WD_ALIGN_PARAGRAPH.LEFT, space_before=0, space_after=6):
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after  = Pt(space_after)
    run = p.add_run(text)
    run.bold   = bold
    run.italic = italic
    run.font.size  = Pt(size)
    run.font.color.rgb = color
    return p

# ── Helper: code block ────────────────────────────────────────────────────────
def add_code(lines):
    for line in lines:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after  = Pt(0)
        p.paragraph_format.left_indent  = Cm(1)
        run = p.add_run(line)
        run.font.name = 'Courier New'
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x20, 0x60, 0x20)

# ══════════════════════════════════════════════════════════════════════════════
# COVER / TITLE
# ══════════════════════════════════════════════════════════════════════════════
title = doc.add_heading('', 0)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
tr = title.add_run('ECDSA P-256 — Technical Deep Dive')
tr.font.color.rgb = NAVY
tr.font.size      = Pt(26)
tr.bold           = True

sub = doc.add_paragraph()
sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
sr = sub.add_run('Post-Quantum Vulnerability Analysis & Migration Guide')
sr.font.size      = Pt(13)
sr.font.color.rgb = BLUE
sr.italic         = True
sub.paragraph_format.space_after = Pt(4)

proj = doc.add_paragraph()
proj.alignment = WD_ALIGN_PARAGRAPH.CENTER
pr = proj.add_run('QuantumShield Project  |  Prepared by Mayan Yadav')
pr.font.size      = Pt(10)
pr.font.color.rgb = LGRAY
proj.paragraph_format.space_after = Pt(18)

doc.add_paragraph()   # spacer

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — WHAT IS ECDSA P-256
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('1. What is ECDSA P-256?', level=1)
h.runs[0].font.color.rgb = NAVY

add_para(
    'ECDSA stands for Elliptic Curve Digital Signature Algorithm. '
    'P-256 refers to the specific elliptic curve used, also known as secp256r1 or prime256v1. '
    'It is the most widely deployed digital signature algorithm on the internet today.',
    size=11, color=GRAY
)

add_para('Used In:', bold=True, size=11, color=NAVY, space_before=6)
items = [
    'Every HTTPS / TLS connection (web browsing)',
    'SSH authentication (servers and users)',
    'JWT Tokens (ES256) — login sessions for apps',
    'X.509 Certificates — SSL certs on every website',
    'Bitcoin & Ethereum wallet signatures',
    'Android APK signing & Windows code signing',
    'CI/CD pipeline code signing',
]
for item in items:
    p = doc.add_paragraph(style='List Bullet')
    p.paragraph_format.space_after = Pt(2)
    run = p.add_run(item)
    run.font.size      = Pt(11)
    run.font.color.rgb = GRAY

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — THE MATH
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('2. The Math Behind It', level=1)
h.runs[0].font.color.rgb = NAVY

add_para(
    'An elliptic curve is defined by the equation:',
    size=11, color=GRAY
)
add_code(['  y² = x³ + ax + b  (mod p)'])
add_para('For the P-256 curve specifically:', size=11, color=GRAY, space_before=6)
add_code(['  y² = x³ - 3x + b  (mod p)',
          '',
          '  Where p = 2²⁵⁶ - 2²²⁴ + 2¹⁹² + 2⁹⁶ - 1   (a 256-bit prime)'])

doc.add_paragraph()
add_para('Key Generation — Step by Step:', bold=True, size=11, color=NAVY)
add_code([
    '  Step 1: Pick a random private key:   d  (256-bit secret number)',
    '  Step 2: Multiply a fixed base point: Q = d × G   (point on the curve)',
    '  Step 3: Public key  = Q   (shared openly)',
    '          Private key = d   (kept secret)',
])

doc.add_paragraph()
add_para(
    'The security relies on the Elliptic Curve Discrete Logarithm Problem (ECDLP): '
    '"Given Q and G, find d." This is computationally impossible for classical computers.',
    size=11, color=GRAY, italic=True
)

doc.add_paragraph()

# Signing & Verification
add_para('How Signing Works:', bold=True, size=11, color=NAVY)
add_code([
    '  1. Hash your message:      h = SHA256(message)',
    '  2. Pick random number:     k  (secret, one-time use)',
    '  3. Compute point:          R = k × G',
    '  4. Signature = (r, s) where:',
    '        r = R.x mod n',
    '        s = k⁻¹(h + d·r) mod n',
    '  5. Send: (message, r, s)',
])

doc.add_paragraph()
add_para('How Verification Works:', bold=True, size=11, color=NAVY)
add_code([
    '  1. Hash the message:     h = SHA256(message)',
    '  2. Compute:              u1 = h·s⁻¹ mod n',
    '                           u2 = r·s⁻¹ mod n',
    '  3. Compute point:        X = u1·G + u2·Q',
    '  4. Valid if:             X.x ≡ r (mod n)',
])

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — QUANTUM THREAT
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading("3. Why Quantum Computers Break ECDSA P-256", level=1)
h.runs[0].font.color.rgb = NAVY

add_para(
    "Shor's Algorithm (1994) runs on a quantum computer and solves the "
    "Elliptic Curve Discrete Logarithm Problem efficiently:",
    size=11, color=GRAY
)
add_code([
    '  Classical Computer:',
    '    Given Q = d × G  →  Finding d takes 2¹²⁸ operations  (IMPOSSIBLE)',
    '',
    '  Quantum Computer (Shor\'s Algorithm):',
    '    Given Q = d × G  →  Finding d takes O((log n)³) steps (TRIVIAL)',
])

doc.add_paragraph()
add_para('What an attacker can do once they recover d (private key):', bold=True, size=11, color=RED)
dangers = [
    'Forge any digital signature on any document',
    'Impersonate any server, user, or service',
    'Sign malware as trusted software',
    'Drain all Ethereum and Bitcoin wallets',
    'Issue fraudulent SSL certificates for any website',
    'Backdoor CI/CD pipelines through forged code signatures',
]
for d in dangers:
    p = doc.add_paragraph(style='List Bullet')
    run = p.add_run(d)
    run.font.size      = Pt(11)
    run.font.color.rgb = RED
    p.paragraph_format.space_after = Pt(2)

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — WHERE P-256 IS USED (TABLE)
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('4. Where P-256 is Used — What is at Risk', level=1)
h.runs[0].font.color.rgb = NAVY

tbl = doc.add_table(rows=1, cols=3)
tbl.style = 'Table Grid'
tbl.alignment = WD_TABLE_ALIGNMENT.CENTER

hdr_cells = tbl.rows[0].cells
headers   = ['System', 'How P-256 is Used', 'Risk if Broken']
for i, (cell, text) in enumerate(zip(hdr_cells, headers)):
    shade_cell(cell, '0D1B3E')
    run = cell.paragraphs[0].add_run(text)
    run.bold           = True
    run.font.color.rgb = WHITE
    run.font.size      = Pt(10)
    cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER

rows_data = [
    ('HTTPS / TLS 1.3',      'Server cert signing & key exchange', 'All web traffic decrypted'),
    ('SSH Authentication',   'Host auth & user keys',               'Server impersonation, backdoor'),
    ('JWT Tokens (ES256)',   'Signs authentication tokens',         'Full account takeover'),
    ('X.509 Certificates',  'Signs SSL certificates',              'Fake websites, MITM attacks'),
    ('Ethereum / Bitcoin',   'Signs all wallet transactions',       'All crypto wallets drained'),
    ('Android APK Signing', 'Verifies app authenticity',           'Malicious app distribution'),
    ('Code Signing CI/CD',  'Signs release binaries',              'Supply chain attacks'),
]
alt = False
for row in rows_data:
    cells = tbl.add_row().cells
    bg = 'EAF0FB' if alt else 'FFFFFF'
    for j, (cell, text) in enumerate(zip(cells, row)):
        shade_cell(cell, bg)
        run = cell.paragraphs[0].add_run(text)
        run.font.size = Pt(10)
        run.font.color.rgb = RED if j == 2 else GRAY
    alt = not alt

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — HOW QUANTUMSHIELD DETECTS IT
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('5. How QuantumShield Detects ECDSA P-256', level=1)
h.runs[0].font.color.rgb = NAVY

add_para('QuantumShield scans your source code using regex rules in discovery.py:', size=11, color=GRAY)

add_para('Rule — Go Language:', bold=True, size=10, color=BLUE, space_before=6)
add_code([
    '  Pattern: ecdsa\\.GenerateKey|elliptic\\.P256|elliptic\\.P384',
    '  Severity: CRITICAL',
    '  Recommends: NIST FIPS 204 (ML-DSA-6528)',
])

add_para('Vulnerable Code Examples Detected:', bold=True, size=10, color=RED, space_before=8)
add_code([
    '  // Go ❌',
    '  privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)',
    '',
    '  // Python ❌',
    '  key = ec.generate_private_key(ec.SECP256R1())',  # quantumshield-ignore
    '',
    '  // Java ❌',
    '  KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");',
    '  kpg.initialize(new ECGenParameterSpec("secp256r1"));',
])

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — REPLACEMENT (NIST FIPS 204)
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('6. Quantum-Safe Replacement — NIST FIPS 204 (ML-DSA)', level=1)
h.runs[0].font.color.rgb = NAVY

add_para(
    'ML-DSA (Module-Lattice Digital Signature Algorithm), formerly CRYSTALS-Dilithium, '
    'is the primary NIST 2024 replacement for ECDSA. It is based on the '
    'Module Learning With Errors (MLWE) lattice problem — which no known '
    'quantum algorithm can solve efficiently.',
    size=11, color=GRAY
)

doc.add_paragraph()
add_para('Refactored Code (QuantumShield Output):', bold=True, size=10, color=GREEN, space_before=6)
add_code([
    '  // BEFORE — Vulnerable ❌',
    '  privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)',
    '  r, s, _ := ecdsa.Sign(rand.Reader, privateKey, hash)',
    '',
    '  // AFTER — QuantumShield Refactored ✅  (NIST FIPS 204)',
    '  privKey, pubKey, _ := mldsa.GenerateKey(mldsa.MLDSA6528, rand.Reader)',
    '  signature, _ := mldsa.Sign(privKey, message)',
])

doc.add_paragraph()

# Comparison table
add_para('ECDSA P-256  vs.  ML-DSA-6528 (FIPS 204) — Side by Side:', bold=True, size=11, color=NAVY)

tbl2 = doc.add_table(rows=1, cols=3)
tbl2.style = 'Table Grid'
tbl2.alignment = WD_TABLE_ALIGNMENT.CENTER

hdr2 = tbl2.rows[0].cells
for cell, text in zip(hdr2, ['Property', 'ECDSA P-256', 'ML-DSA-6528 (FIPS 204)']):
    shade_cell(cell, '1A6BC4')
    run = cell.paragraphs[0].add_run(text)
    run.bold = True
    run.font.color.rgb = WHITE
    run.font.size = Pt(10)
    cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER

cmp_rows = [
    ('Security Basis',       'Elliptic Curve Discrete Log', 'Module Lattice (MLWE)'),
    ('Classical Security',   '128 bits ✔',                  '128 bits ✔'),
    ('Quantum Security',     '0 bits ✘  BROKEN',             '128 bits ✔  SAFE'),
    ('Public Key Size',      '64 bytes',                    '1,952 bytes'),
    ('Signature Size',       '64 bytes',                    '3,293 bytes'),
    ('Speed',                'Very Fast',                   'Fast'),
    ('NIST Standard',        'FIPS 186 (1994)',              'FIPS 204 (Aug 2024)'),
    ('Quantum Safe?',        'NO ✘',                        'YES ✔'),
]
alt = False
for row in cmp_rows:
    cells = tbl2.add_row().cells
    bg = 'F5F5F5' if alt else 'FFFFFF'
    for j, (cell, text) in enumerate(zip(cells, row)):
        shade_cell(cell, bg)
        run = cell.paragraphs[0].add_run(text)
        run.font.size = Pt(10)
        if j == 1 and ('BROKEN' in text or 'NO' in text):
            run.font.color.rgb = RED
            run.bold = True
        elif j == 2 and ('SAFE' in text or 'YES' in text):
            run.font.color.rgb = GREEN
            run.bold = True
        else:
            run.font.color.rgb = GRAY
    alt = not alt

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7 — CLI COMMANDS
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('7. QuantumShield CLI Commands to Detect ECDSA P-256', level=1)
h.runs[0].font.color.rgb = NAVY

cmds = [
    ('Scan a folder for ECDSA P-256 and all vulnerable crypto:',
     'python -m quantumshield scan ./src --output cbom.json'),
    ('Calculate HNDL risk score for ECDSA P-256 findings:',
     'python -m quantumshield risk ./src --exposure public --retention 10+'),
    ('Auto-refactor ECDSA P-256 code to ML-DSA (dry run):',
     'python -m quantumshield refactor ./src'),
    ('Auto-refactor and write the changes to files:',
     'python -m quantumshield refactor ./src --write'),
    ('Launch Web Dashboard to visualize findings:',
     'python -m quantumshield ui'),
]
for label, cmd in cmds:
    add_para(label, bold=True, size=10, color=BLUE, space_before=6, space_after=2)
    add_code(['  ' + cmd])

doc.add_paragraph()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 8 — SUMMARY
# ══════════════════════════════════════════════════════════════════════════════
h = doc.add_heading('8. One-Line Summary', level=1)
h.runs[0].font.color.rgb = NAVY

box = doc.add_paragraph()
box.paragraph_format.left_indent  = Cm(1)
box.paragraph_format.right_indent = Cm(1)
box.paragraph_format.space_before = Pt(6)
box.paragraph_format.space_after  = Pt(6)
run = box.add_run(
    '"ECDSA P-256 signs data using elliptic curve math. It is used everywhere on the '
    'internet today — but Shor\'s Algorithm on a quantum computer can extract the private '
    'key and forge any signature. QuantumShield detects every usage automatically and '
    'recommends migration to NIST FIPS 204 (ML-DSA-6528)."'
)
run.bold           = True
run.italic         = True
run.font.size      = Pt(12)
run.font.color.rgb = NAVY

# ── Footer note ───────────────────────────────────────────────────────────────
doc.add_paragraph()
add_para(
    'QuantumShield Project  |  GitHub: github.com/Yadavmayank12/quantumshield  |  '
    'NIST FIPS 203 / 204 / 205  |  August 2024 Standards',
    size=9, color=LGRAY, align=WD_ALIGN_PARAGRAPH.CENTER, space_before=12
)

# ── Save ──────────────────────────────────────────────────────────────────────
out_path = r'C:\Users\mayan\.gemini\antigravity\scratch\quantumshield\ECDSA_P256_QuantumShield.docx'
doc.save(out_path)
print(f"[+] Word document saved to:\n    {out_path}")
