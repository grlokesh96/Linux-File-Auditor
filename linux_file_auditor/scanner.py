import fnmatch
import grp
import mimetypes
import os
import pwd
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from .models import FIELDS, LEVELS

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
