"""Read-only filesystem access for the desktop's local data projections."""

import json
import os
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from time import sleep

from gui.cancellation import check_cancelled

MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_AUDIT_LINE = 1024 * 1024
MAX_RECORDS = 250_000
READ_ERRORS = (OSError, ValueError, RecursionError)
_warnings = ContextVar("desktop_load_warnings", default=None)


@contextmanager
def collect_warnings():
    warnings = set()
    token = _warnings.set(warnings)
    try:
        yield warnings
    finally:
        _warnings.reset(token)


def warn(message):
    warnings = _warnings.get()
    if warnings is not None:
        warnings.add(message)


def data_root():
    return Path.cwd() / "data"


def checked_path(path):
    root = data_root()
    absolute = Path(os.path.abspath(path))
    relative = absolute.relative_to(root)
    current = root
    for part in ("", *relative.parts):
        current = current / part
        metadata = current.lstat()
        if stat.S_ISLNK(metadata.st_mode) or getattr(
            metadata, "st_file_attributes", 0
        ) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise PermissionError("Unsafe desktop data path")
    return absolute


@contextmanager
def open_data_file(path):
    # Anchor directory traversal to open descriptors where supported.
    root = data_root()
    relative = Path(os.path.abspath(path)).relative_to(root)
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(root, directory_flags)
        try:
            for part in relative.parts[:-1]:
                next_directory = os.open(part, directory_flags, dir_fd=directory)
                os.close(directory)
                directory = next_directory
            descriptor = os.open(
                relative.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory
            )
        finally:
            os.close(directory)
        with os.fdopen(descriptor, "rb") as file:
            yield regular_file(file)
    else:
        resolved = checked_path(path)
        expected = resolved.lstat()
        if not stat.S_ISREG(expected.st_mode):
            raise ValueError("Unsupported desktop data file")
        with resolved.open("rb") as file:
            opened = os.fstat(file.fileno())
            current = checked_path(path).lstat()
            if not (os.path.samestat(expected, opened) and os.path.samestat(opened, current)):
                raise PermissionError("Desktop data path changed during open")
            yield regular_file(file)


def regular_file(file):
    metadata = os.fstat(file.fileno())
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_FILE_BYTES
            or metadata.st_nlink > 1):
        raise ValueError("Unsupported desktop data file")
    return file


def read_json_snapshot(path):
    with open_data_file(path) as file:
        original = os.fstat(file.fileno())
        content = bytearray()
        while chunk := file.read(1024 * 1024):
            check_cancelled()
            content.extend(chunk)
            if len(content) > MAX_FILE_BYTES:
                raise ValueError("Desktop data file exceeds size limit")
        final = os.fstat(file.fileno())
        if (original.st_size, original.st_mtime_ns) != (final.st_size, final.st_mtime_ns):
            raise OSError("Desktop data changed during read")
        return json.loads(content.decode("utf-8"))


def read_json(path):
    # Snapshot writers can briefly leave an empty or incomplete JSON file.
    for attempt in range(3):
        try:
            return read_json_snapshot(path)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as error:
            if isinstance(error, (FileNotFoundError, PermissionError)) or (
                isinstance(error, OSError) and error.errno is not None
            ) or attempt == 2:
                raise
            check_cancelled()
            sleep(0.025)


def read_collection(path, label, *, required=False):
    try:
        records = read_json(path)
    except FileNotFoundError:
        if required:
            raise
        warn(f"{label}: store not present")
        return []
    if not isinstance(records, list):
        raise ValueError("Invalid desktop data collection")
    if len(records) > MAX_RECORDS:
        warn(f"{label}: record limit reached")
    result = []
    for record in records[:MAX_RECORDS]:
        check_cancelled()
        if isinstance(record, dict):
            result.append(record)
        else:
            warn(f"{label}: malformed records omitted")
    return result


def read_records(directory, label, *, nested=False):
    try:
        safe_directory = checked_path(directory)
    except FileNotFoundError:
        return
    if not safe_directory.is_dir():
        raise ValueError("Invalid desktop data directory")
    if nested:
        # S5 stores exactly case/run/record, so traversal needs one extra level.
        def paths():
            for run in safe_directory.iterdir():
                if run.is_symlink() or getattr(run, "is_junction", lambda: False)():
                    warn(f"{label}: unsafe path omitted")
                elif run.is_dir():
                    yield from run.glob("*.json")
        files = paths()
    else:
        files = safe_directory.glob("*.json")
    for index, path in enumerate(files):
        check_cancelled()
        if index >= MAX_RECORDS:
            warn(f"{label}: record limit reached")
            break
        try:
            record = read_json_snapshot(path)
            if not isinstance(record, dict):
                raise ValueError("Invalid desktop record")
        except READ_ERRORS:
            warn(f"{label}: unreadable or malformed records omitted")
            continue
        yield path, record


def audit_lines(file, remaining):
    # Read large blocks so Windows-mounted stores do not incur line-by-line I/O.
    tail = b""
    oversized = False
    while remaining:
        check_cancelled()
        chunk = file.read(min(remaining, 1024 * 1024))
        if not chunk:
            warn("Audit: file changed during read")
            return
        remaining -= len(chunk)
        *lines, partial = chunk.split(b"\n")
        if lines:
            if oversized:
                yield None
            else:
                yield tail + lines[0]
            yield from lines[1:]
            tail = b""
            oversized = False
        if not oversized:
            if len(tail) + len(partial) > MAX_AUDIT_LINE:
                oversized = True
                tail = b""
            else:
                tail += partial
    if tail or oversized:
        warn("Audit: incomplete tail")


def read_audit(path):
    try:
        with open_data_file(path) as file:
            size = os.fstat(file.fileno()).st_size
            for index, line in enumerate(audit_lines(file, size)):
                check_cancelled()
                if index == MAX_RECORDS:
                    warn("Audit: record limit reached")
                    break
                if line is None or len(line) > MAX_AUDIT_LINE:
                    warn("Audit: oversized line omitted")
                    continue
                if not line.strip():
                    continue
                try:
                    record = json.loads(line.decode("utf-8"))
                    if not isinstance(record, dict):
                        raise ValueError("Invalid audit record")
                except (UnicodeError, ValueError, RecursionError):
                    warn("Audit: malformed records omitted")
                    continue
                yield record
    except FileNotFoundError:
        warn("Audit: store not present")
