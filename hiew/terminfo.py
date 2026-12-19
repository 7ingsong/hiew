import os
import re
import subprocess
import sys
import tempfile


def _cache_dir():
    base = os.environ.get('XDG_CACHE_HOME') or os.path.expanduser('~/.cache')
    return os.path.join(base, 'hiew', 'terminfo')


def _compiled(d, term):
    return any(os.path.isfile(os.path.join(d, sub, term)) for sub in (term[0], '%02x' % ord(term[0])))


def drop_rep():
    if sys.platform.startswith('win'):
        return None
    term = os.environ.get('TERM', '')
    if not term or '/' in term:
        return None
    try:
        import curses
        if getattr(curses, 'ncurses_version', (99,)) >= (6, 1):
            return None
        d = _cache_dir()
        if not _compiled(d, term):
            src = subprocess.run(['infocmp', '-x', term], capture_output=True, text=True, check=True).stdout
            src, n = re.subn(r'(?<![^\s,])rep=[^,]*,', '', src)
            if not n:
                return None
            os.makedirs(d, exist_ok=True)
            with tempfile.NamedTemporaryFile('w', suffix='.ti', delete=False) as f:
                f.write(src)
            try:
                subprocess.run(['tic', '-x', '-o', d, f.name], capture_output=True, check=True)
            finally:
                os.unlink(f.name)
            if not _compiled(d, term):
                return None
    except Exception:
        return None
    prev = os.environ.get('TERMINFO')
    os.environ['TERMINFO'] = d

    def restore():
        if prev is None:
            os.environ.pop('TERMINFO', None)
        else:
            os.environ['TERMINFO'] = prev
    return restore
