import sys
from pathlib import Path

root = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(root / 'sdk' / 'python'), str(root / 'backend')]

