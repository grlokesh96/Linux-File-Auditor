#!/usr/bin/env python3
"""Read-only Linux metadata audit. Reports contain sensitive paths; protect them."""
import argparse
import csv
import fnmatch
import grp
import html
import json
import mimetypes
import os
import pwd
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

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

def scan(args):
    rows, errors = [], []
    root = Path(args.root).resolve(strict=True)
    if not root.is_dir(): raise ValueError('Root must be a directory')
    output = Path(args.output).resolve()
    device = root.stat().st_dev
    now = time.time()
    def excluded(p):
        return p == output or p in (Path('/proc'),Path('/sys'),Path('/dev')) or any(fnmatch.fnmatch(str(p),pattern) for pattern in args.exclude)
    def error(e): errors.append(str(e))
    for base, dirs, files in os.walk(root,followlinks=False,onerror=error):
        for name in dirs[:]:
            p = Path(base)/name
            try:
                s = p.lstat()
                if excluded(p) or not stat.S_ISDIR(s.st_mode) or (not args.cross_mounts and s.st_dev != device): dirs.remove(name)
            except OSError as e: dirs.remove(name); error(e)
        for name in files:
            p = Path(base)/name
            if excluded(p): continue
            try:
                s = p.lstat()
                if stat.S_ISREG(s.st_mode) and (args.cross_mounts or s.st_dev==device): rows.append(inspect(p,s,args,now))
            except (OSError, ValueError, OverflowError) as e: error(e)
    return rows, errors

def safe_cell(v):
    if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')): return "'"+v
    return v

def reports(rows, errors, out, formats):
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    summary = {level:sum(r['severity']==level for r in rows) for level in LEVELS}
    (out/'summary.json').write_text(json.dumps({'files':len(rows),'severity':summary,'errors':errors},indent=2))
    intro = f'Files: {len(rows)} | Scan errors: {len(errors)} | '+', '.join(f'{k}: {v}' for k,v in summary.items())
    for fmt in formats:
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
    return summary

def notify(summary, count, errors):
    message=f'Linux file audit: {count} files; {errors} scan errors. '+', '.join(f'{k}: {v}' for k,v in summary.items())
    failed=False
    for env,key,host in [('SLACK_WEBHOOK_URL','text','hooks.slack.com'),('DISCORD_WEBHOOK_URL','content','discord.com')]:
        url=os.getenv(env)
        if not url: continue
        from urllib.parse import urlparse
        p=urlparse(url)
        if p.scheme!='https' or p.hostname!=host: print(f'Invalid {env} endpoint',file=sys.stderr); failed=True; continue
        try:
            req=Request(url,data=json.dumps({key:message}).encode(),headers={'Content-Type':'application/json','User-Agent':'LinuxFileAudit/1.0'},method='POST')
            with urlopen(req,timeout=15) as response: pass
        except Exception: print(f'{env} notification failed',file=sys.stderr); failed=True
    return failed

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('root'); p.add_argument('--output',default='audit-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')); p.add_argument('--large-mib',type=float,default=100); p.add_argument('--stale-days',type=int,default=90); p.add_argument('--exclude',action='append',default=[]); p.add_argument('--cross-mounts',action='store_true'); p.add_argument('--formats',nargs='+',choices=['html','pdf','xlsx','csv','docx'],default=['html','pdf','xlsx','csv','docx']); p.add_argument('--notify',action='store_true'); p.add_argument('--fail-on',choices=LEVELS[1:]); args=p.parse_args()
    if args.large_mib<=0 or args.stale_days<=0: p.error('Thresholds must be positive')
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
