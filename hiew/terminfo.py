"""Work around old ncurses sending wide characters through the terminfo `rep` capability.

ncurses 6.0 (the one macOS ships, and so the one python.org and uv Pythons use there) compresses
a run of identical characters into "char + rep", even for non-ASCII ones. `rep` is "%p1%c...",
and %c sends a single byte, so a run of '\u2550' (box top/bottom) is drawn as 'PPPP...' (0x2550 & 0xff).
xterm-256color has `rep`; xterm, screen-256color and tmux-256color do not.

Fix: compile a copy of the terminal's entry without `rep` into a cache directory and point
TERMINFO at it before curses starts. Newer ncurses only uses `rep` for ASCII and is left alone.
"""
import os
import re
import subprocess
import sys
import tempfile


def _cache_dir():
    base = os.environ.get('XDG_CACHE_HOME') or os.path.expanduser('~/.cache')
    return os.path.join(base, 'hiew', 'terminfo')


def _compiled(d, term):
    # ncurses stores entries under the first letter, or its hex code on case-insensitive filesystems
    return any(os.path.isfile(os.path.join(d, sub, term)) for sub in (term[0], '%02x' % ord(term[0])))


def drop_rep():
    """Apply the workaround if needed; returns a function that restores TERMINFO, or None."""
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
        if not _compiled(d, term):   # cached entries exist only for terminals that had `rep`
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

    def restore():   # ncurses has read the entry by now; child processes get the user's TERMINFO back
        if prev is None:
            os.environ.pop('TERMINFO', None)
        else:
            os.environ['TERMINFO'] = prev
    return restore
