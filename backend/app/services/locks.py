"""Single-worker coordination between policy activation and cloud dispatch."""
from threading import RLock

policy_egress_lock = RLock()
