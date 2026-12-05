"""Read-only Linux metadata audit. Reports contain sensitive paths; protect them."""
import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from .models import LEVELS
from .scanner import scan
from .reporting import reports
from .notifications import notify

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
