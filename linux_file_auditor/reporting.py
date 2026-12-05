import csv
import tempfile
import html
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from .models import FIELDS, LEVELS

def display_text(value):
    # Preserve unusual Linux filenames as printable escapes across XML reports.
    return ''.join(c if (c in '\\t\\n\\r' or 32 <= ord(c) <= 0xD7FF or
                         0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)
                   else ascii(c)[1:-1] for c in value)

@contextmanager
def private_output(out):
    # Open each component without following symlinks; pin the new directory
    # via a Linux directory descriptor while report libraries write by path.
    out = Path(os.path.abspath(out))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in out.parts[1:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        if out == Path('/'):
            raise ValueError('Output must be a new directory')
        os.mkdir(out.name, 0o700, dir_fd=fd)
        child = os.open(out.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            st = os.fstat(child)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError('Unsafe output directory')
            yield Path('/proc/self/fd') / str(child)
        finally:
            os.close(child)
    finally:
        os.close(fd)

def safe_cell(v):
    if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')): return "'"+v
    return v

def reports(rows, errors, out, formats):
    with private_output(out) as pinned:
        return write_reports(rows, errors, pinned, formats)

def write_reports(rows, errors, out, formats):
    rows = [{k: display_text(v) if isinstance(v, str) else v for k,v in r.items()} for r in rows]
    summary = {level:sum(r['severity']==level for r in rows) for level in LEVELS}
    intro = f'Files: {len(rows)} | Scan errors: {len(errors)} | '+', '.join(f'{k}: {v}' for k,v in summary.items())
    outcomes = {}
    for fmt in dict.fromkeys(formats):
        try:
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                stage = Path(tmp)
                write_format(rows, errors, stage, fmt, summary, intro)
                source = stage / ('audit.' + fmt)
                source.chmod(0o600)
                os.replace(source, out / source.name)
            outcomes[fmt] = 'success'
        except Exception as exc:
            outcomes[fmt] = 'failed: ' + type(exc).__name__
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        stage = Path(tmp) / 'summary.json'
        stage.write_text(json.dumps({'files':len(rows),'severity':summary,'errors':errors,'reports':outcomes},indent=2), encoding='utf-8')
        stage.chmod(0o600)
        os.replace(stage, out / 'summary.json')
    if any(v != 'success' for v in outcomes.values()):
        raise RuntimeError('One or more reports failed; see summary.json')
    return summary

def write_format(rows, errors, out, fmt, summary, intro):
    if fmt=='csv':
        with (out/'audit.csv').open('w',newline='',encoding='utf-8') as f:
            w=csv.writer(f); w.writerow(FIELDS); w.writerows([[safe_cell(r[k]) for k in FIELDS] for r in rows])
    elif fmt=='html':
        def esc(v): return html.escape(str(v))
        body=''.join('<tr>'+''.join(f'<td>{esc(r[k])}</td>' for k in FIELDS)+'</tr>' for r in rows)
        (out/'audit.html').write_text('<!doctype html><meta charset="utf-8"><title>Linux File Audit</title><style>body{font:14px system-ui;margin:32px}table{border-collapse:collapse}td,th{padding:8px;border:1px solid #ccc;text-align:left}th{background:#18344b;color:white}tr:nth-child(even){background:#f1f5f9}</style><h1>Linux File Audit</h1><p>'+esc(intro)+'</p><table><thead><tr>'+''.join(f'<th>{k}</th>' for k in FIELDS)+'</tr></thead><tbody>'+body+'</tbody></table>',encoding='utf-8')
    elif fmt=='xlsx':
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        from openpyxl.utils import get_column_letter
        wb=Workbook(); ws=wb.active; ws.title='Inventory'; ws.append(FIELDS)
        for r in rows: ws.append([safe_cell(r[k]) for k in FIELDS])
        for c in ws[1]: c.font=Font(bold=True,color='FFFFFF'); c.fill=PatternFill('solid',fgColor='18344B')
        ws.freeze_panes='B2'; ws.auto_filter.ref=ws.dimensions
        for i,k in enumerate(FIELDS,1): ws.column_dimensions[get_column_letter(i)].width=60 if k in ('path','findings') else 23
        sh=wb.create_sheet('Summary'); sh.append(['Severity','Count'])
        for k,v in summary.items(): sh.append([k,v])
        sh.append(['Scan errors',len(errors)]); wb.save(out/'audit.xlsx')
    elif fmt=='docx':
        from docx import Document
        doc=Document(); doc.add_heading('Linux File Audit',0); doc.add_paragraph(intro)
        for r in rows:
            doc.add_heading(r['path'],2); doc.add_paragraph('\n'.join(f'{k}: {r[k]}' for k in FIELDS if k!='path'))
        doc.save(out/'audit.docx')
    elif fmt=='pdf':
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        styles=getSampleStyleSheet(); story=[Paragraph('Linux File Audit',styles['Title']),Paragraph(html.escape(intro),styles['Normal'])]
        for r in rows:
            story.extend([Spacer(1,8),Paragraph(html.escape(r['path']),styles['Heading3']),Paragraph('<br/>'.join(html.escape(f'{k}: {r[k]}') for k in FIELDS if k!='path'),styles['Normal'])])
        SimpleDocTemplate(str(out/'audit.pdf')).build(story)

