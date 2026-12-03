from contextlib import contextmanager
from contextvars import ContextVar


class Cancelled(Exception):
    pass


_cancellation = ContextVar("desktop_task_cancellation", default=None)


def check_cancelled():
    flag = _cancellation.get()
    if flag is not None and flag.is_set():
        raise Cancelled


@contextmanager
def task_cancellation(flag):
    token = _cancellation.set(flag)
    try:
        yield
    finally:
        _cancellation.reset(token)
