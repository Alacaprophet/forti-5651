"""Console helpers so the CLI behaves the same on Windows, macOS and Linux."""

import sys


def setup_stdio():
    """Make stdin/stdout/stderr safe for non-ASCII text.

    On Windows, Python falls back to the legacy code page (cp1252, cp1254 ...)
    when output is redirected to a file or a pipe, and characters such as
    'ş' or '✓' then raise UnicodeEncodeError. Use UTF-8 there. On other
    systems keep the configured encoding but never crash on output.
    Config files and invoices are UTF-8, so stdin is read as UTF-8 everywhere.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if sys.platform == "win32":
                stream.reconfigure(encoding="utf-8", errors="replace")
            elif (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass


def enable_ansi():
    """Return True if ANSI colors will render on this console.

    Windows 10+ consoles understand ANSI escapes only after virtual terminal
    processing is switched on; older consoles never do.
    """
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False
