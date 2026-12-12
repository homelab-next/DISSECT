"""The ONE module that reaches the file system. Every call that opens, lists, creates or tests a file is made here and nowhere else
(a test reads the code of every module to prove it).

What may be read, and by whom:

  read_record_file   a record file or a catalogue snapshot NAMED ON THE COMMAND LINE: a regular file (never a link), no larger than
                     a limit, UTF-8 text with no NUL and no stray control character. A file that is anything else is Unreadable and
                     its bytes are never echoed: the reason is a fixed wording.
  read_stored / names   files and folder names under the data folder (`--data DIR`) or the private folder, by a plain relative
                     name of the library's own making.
  write_new          one new file under the data folder, made atomically and never over an existing one.

A sample is never read: no function here takes a path to one, and no command offers one to it.
"""

import os
import re
import stat

PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,120}")


class Unreadable(Exception):
    """A file that is left out; the message is a fixed wording that holds nothing of the file."""


def _plain(rel):
    parts = rel.split("/")
    if not parts or not all(PART.fullmatch(p) and p not in (".", "..") for p in parts):
        raise Unreadable("has a name that is not plain")
    return parts


def _read_bytes(path, limit):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Unreadable("is not there") from None
    except (OSError, ValueError):
        raise Unreadable("cannot be read") from None
    if stat.S_ISLNK(info.st_mode):
        raise Unreadable("is a symbolic link, which is not followed")
    if not stat.S_ISREG(info.st_mode):
        raise Unreadable("is not a regular file")
    if info.st_size > limit:
        raise Unreadable(f"is larger than {limit} bytes")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise Unreadable("cannot be read") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable("is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
    except OSError:
        raise Unreadable("cannot be read") from None
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise Unreadable(f"is larger than {limit} bytes")
    return raw


def _text(raw):
    if b"\x00" in raw:
        raise Unreadable("is not text")
    try:
        said = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Unreadable("is not UTF-8 text") from None
    if any(ord(c) < 32 and c not in "\n\r\t" for c in said):
        raise Unreadable("is not text")
    return said


def read_record_file(path, limit):
    """The text of a record file or a snapshot named on the command line, or Unreadable."""
    return _text(_read_bytes(os.fspath(path), limit))


def read_stored(root, rel, limit):
    """The text of a file under a folder of the library's own (the data folder or the private one), or Unreadable."""
    return _text(_read_bytes(os.path.join(os.fspath(root), *_plain(rel)), limit))


def names(root, sub=""):
    """The sorted names of the regular files and folders under root/sub (links are left out); None where it is not a folder."""
    folder = os.path.join(os.fspath(root), *_plain(sub)) if sub else os.fspath(root)
    try:
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return None
        with os.scandir(folder) as entries:
            return sorted(e.name for e in entries if e.is_dir(follow_symlinks=False) or e.is_file(follow_symlinks=False))
    except (OSError, ValueError):
        return None


def is_folder(path):
    try:
        return stat.S_ISDIR(os.lstat(os.fspath(path)).st_mode)
    except (OSError, ValueError):
        return False


def is_file_here(root, rel):
    try:
        return stat.S_ISREG(os.lstat(os.path.join(os.fspath(root), *_plain(rel))).st_mode)
    except (OSError, ValueError, Unreadable):
        return False


def write_new(root, rel, text):
    """Write a new file under root, atomically; FileExistsError where one is there already (a record is written once)."""
    parts = _plain(rel)
    folder = os.path.join(os.fspath(root), *parts[:-1])
    os.makedirs(folder, exist_ok=True)
    final = os.path.join(folder, parts[-1])
    temporary = os.path.join(folder, ".new-" + parts[-1])
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        try:
            os.link(temporary, final)
        except FileExistsError:
            raise
        except OSError:
            if os.path.lexists(final):
                raise FileExistsError(final) from None
            os.rename(temporary, final)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass
