import json
import os
import sys
from urllib.request import Request, build_opener, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def notify(summary, count, errors):
    message=f'Linux file audit: {count} files; {errors} scan errors. '+', '.join(f'{k}: {v}' for k,v in summary.items())
    failed=False
    configured=False
    for env,key,host in [('SLACK_WEBHOOK_URL','text','hooks.slack.com'),('DISCORD_WEBHOOK_URL','content','discord.com')]:
        url=os.getenv(env)
        if not url: continue
        configured=True
        from urllib.parse import urlparse
        try:
            p=urlparse(url)
            valid = p.scheme == 'https' and p.hostname == host and p.port in (None, 443) and not (p.username or p.password or p.fragment)
        except ValueError:
            valid = False
        if not valid: print(f'Invalid {env} endpoint',file=sys.stderr); failed=True; continue
        try:
            req=Request(url,data=json.dumps({key:message}).encode(),headers={'Content-Type':'application/json','User-Agent':'LinuxFileAudit/1.0'},method='POST')
            with build_opener(NoRedirect()).open(req,timeout=15) as response: pass
        except Exception: print(f'{env} notification failed',file=sys.stderr); failed=True
    if not configured:
        print('No notification webhook configured', file=sys.stderr)
    return failed or not configured
