#!/usr/bin/env python3
"""Read-only Linux metadata audit. Reports contain sensitive paths; protect them."""
import argparse
import csv
import fnmatch
import grp
import html
import json
import mimetypes
import math
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from contextlib import contextmanager
import os
import pwd
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler

LEVELS = ['Informational', 'Low', 'Medium', 'High', 'Critical']
FIELDS = ['path','type','mime','size_bytes','modified_utc','age_days','access_age_days','owner','uid','group','gid','permissions','octal','severity','findings']

def identity(number, lookup, attr):
    try: return getattr(lookup(number), attr), True
    except KeyError: return str(number), False

def inspect(path, s, args, now):
    mode = s.st_mode
    owner, known_u = identity(s.st_uid, pwd.getpwuid, 'pw_name')
    group, known_g = identity(s.st_gid, grp.getgrgid, 'gr_name')
    age = max(0, (now-s.st_mtime)/86400)
    access = max(0, (now-s.st_atime)/86400)
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]
    findings = []
    def add(level, message): findings.append((level,message))
    private = name in {'id_rsa','id_ed25519','id_ecdsa','id_dsa'} or name.endswith(('.key','.p12','.pfx'))
    sensitive = private or name in {'shadow','gshadow','.env','.netrc','.npmrc','credentials','kubeconfig'} or name.startswith('.env.') or ('.kube' in parts and name=='config') or ('.aws' in parts and name=='credentials') or name.endswith(('.pem','.tfstate','.tfstate.backup'))
    if sensitive:
        add('Medium','Potential sensitive file (name/path heuristic)')
        if mode & 0o044: add('Critical' if private and mode & 0o004 else 'High','Sensitive file readable by group or others')
    if mode & stat.S_IWOTH: add('High','World-writable regular file')
    if mode & (stat.S_ISUID | stat.S_ISGID): add('Medium','SUID/SGID bit set; review authorization')
    if not known_u or not known_g: add('Medium','Unresolved owner or group')
    if s.st_size >= args.large_mib*1024**2: add('Low','Large file')
    if access >= args.stale_days and age >= args.stale_days: add('Low','Potentially inactive file')
    return dict(zip(FIELDS,[str(path),'regular',mimetypes.guess_type(str(path))[0] or 'unknown',s.st_size,datetime.fromtimestamp(s.st_mtime,timezone.utc).isoformat(),round(age,2),round(access,2),owner,s.st_uid,group,s.st_gid,stat.filemode(mode),format(stat.S_IMODE(mode),'04o'),max((x[0] for x in findings),key=LEVELS.index,default='Informational'),'; '.join(x[1] for x in findings)]))

SPECIAL = tuple(Path(p) for p in ('/proc', '/sys', '/dev'))

def under(path, parent):
    return path == parent or parent in path.parents

def scan(args):
    rows, errors = [], []
    root = Path(args.root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Root must be a directory')
    output = Path(args.output).resolve()
    if any(under(root, p) for p in SPECIAL) or under(root, output):
        raise ValueError('Root is excluded or inside the output directory')
    device = root.stat().st_dev
    now = time.time()
    def excluded(p):
        return under(p, output) or any(under(p, x) for x in SPECIAL) or any(
            fnmatch.fnmatch(str(p), pattern) for pattern in args.exclude)
    if excluded(root):
        raise ValueError('Root matches an exclusion')
    def error(e):
        errors.append(str(e))
    for base, dirs, files, fd in os.fwalk(root, follow_symlinks=False, onerror=error):
        if not args.cross_mounts and os.fstat(fd).st_dev != device:
            dirs[:] = []
            continue
        for name in dirs[:]:
            p = Path(base)/name
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if excluded(p) or not stat.S_ISDIR(st.st_mode) or (not args.cross_mounts and st.st_dev != device):
                    dirs.remove(name)
            except OSError as e:
                dirs.remove(name)
                error(e)
        for name in files:
            p = Path(base)/name
            if excluded(p):
                continue
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and (args.cross_mounts or st.st_dev == device):
                    rows.append(inspect(p, st, args, now))
            except (OSError, ValueError, OverflowError) as e:
                error(e)
    return rows, errors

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
        esc=lambda v:html.escape(str(v))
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

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def report_link():
    # An operator supplies an existing authenticated HTTPS report portal.
    url = os.getenv('AUDIT_REPORT_URL')
    if not url:
        return None
    p = urlparse(url)
    if (p.scheme != 'https' or not p.hostname or p.username or p.password
            or p.query or p.fragment or p.port not in (None, 443)
            or any(c.isspace() or c in '<>|' for c in url)):
        raise ValueError('AUDIT_REPORT_URL must be an HTTPS URL without credentials, query or fragment')
    return url

def slack_payload(summary, count, errors, link=None):
    message = f'Linux file audit: {count} files; {errors} scan errors.'
    fields = [{'type':'plain_text','text':f'{k}: {v}'} for k,v in summary.items()]
    blocks = [
        {'type':'header','text':{'type':'plain_text','text':'Linux Security Audit'}},
        {'type':'section','text':{'type':'plain_text','text':message}},
        {'type':'section','fields':fields},
    ]
    if link:
        blocks.append({'type':'actions','elements':[{'type':'button','text':{'type':'plain_text','text':'Open report portal'},'url':link}]})
    return {'text':message + ' ' + ', '.join(f'{k}: {v}' for k,v in summary.items()),'blocks':blocks}

def send_webhook(url, payload):
    req = Request(url, data=json.dumps(payload).encode(), headers={'Content-Type':'application/json','User-Agent':'LinuxFileAudit/1.0'}, method='POST')
    for attempt in range(3):
        try:
            with build_opener(NoRedirect()).open(req, timeout=15) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError('Unexpected webhook status')
            return
        except HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            delay = exc.headers.get('Retry-After', '') if exc.headers else ''
            time.sleep(min(30, int(delay)) if delay.isascii() and delay.isdigit() and len(delay) < 5 else 2 ** attempt)
        except (URLError, TimeoutError):
            # Delivery may already have happened; do not retry ambiguous failures.
            raise

def notify(summary, count, errors):
    message=f'Linux file audit: {count} files; {errors} scan errors. '+', '.join(f'{k}: {v}' for k,v in summary.items())
    failed=False
    configured=False
    try:
        link = report_link()
    except ValueError:
        print('Invalid AUDIT_REPORT_URL', file=sys.stderr)
        return True
    for env,key,host in [('SLACK_WEBHOOK_URL','text','hooks.slack.com'),('DISCORD_WEBHOOK_URL','content','discord.com')]:
        url=os.getenv(env)
        if not url: continue
        configured=True
        try:
            p=urlparse(url)
            valid = p.scheme == 'https' and p.hostname == host and p.port in (None, 443) and not (p.username or p.password or p.fragment)
        except ValueError:
            valid = False
        if not valid:
            print(f'Invalid {env} endpoint',file=sys.stderr)
            failed=True
            continue
        try:
            payload = slack_payload(summary,count,errors,link) if key == 'text' else {key:message}
            send_webhook(url,payload)
        except Exception:
            print(f'{env} notification failed',file=sys.stderr)
            failed=True
    if not configured:
        print('No notification webhook configured', file=sys.stderr)
    return failed or not configured

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('root'); p.add_argument('--output',default='audit-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')); p.add_argument('--large-mib',type=float,default=100); p.add_argument('--stale-days',type=int,default=90); p.add_argument('--exclude',action='append',default=[]); p.add_argument('--cross-mounts',action='store_true'); p.add_argument('--formats',nargs='+',choices=['html','pdf','xlsx','csv','docx'],default=['html','pdf','xlsx','csv','docx']); p.add_argument('--notify',action='store_true'); p.add_argument('--fail-on',choices=LEVELS[1:]); args=p.parse_args()
    if not math.isfinite(args.large_mib) or args.large_mib<=0 or args.stale_days<=0: p.error('Thresholds must be positive')
    os.umask(0o077)
    try:
        rows,errors=scan(args); summary=reports(rows,errors,Path(args.output),args.formats)
        print(json.dumps({'files':len(rows),'severity':summary,'scan_errors':len(errors),'output':args.output},indent=2))
        failed=args.notify and notify(summary,len(rows),len(errors))
        if errors or failed: return 2
        if args.fail_on and any(summary[k] for k in LEVELS[LEVELS.index(args.fail_on):]): return 3
        return 0
    except Exception as e: print(f'Audit failed: {e}',file=sys.stderr); return 2
if __name__=='__main__': sys.exit(main())
