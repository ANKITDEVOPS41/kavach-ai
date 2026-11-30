"""Single-worker coordination for bounded model work and policy egress."""
from contextlib import contextmanager
from threading import BoundedSemaphore, RLock

policy_egress_lock = RLock()
_local_classification_slots = BoundedSemaphore(2)


class ClassificationBusy(RuntimeError):
    """Both local-classification slots remain occupied after two seconds."""


@contextmanager
def local_classification_slot():
    if not _local_classification_slots.acquire(timeout=2):
        raise ClassificationBusy('local classification capacity exhausted')
    try:
        yield
    finally:
        _local_classification_slots.release()
