import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
import os
import sys
from urllib.request import Request, build_opener, HTTPRedirectHandler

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

