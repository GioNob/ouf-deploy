"""Check the approved D-107 maintenance interval in protected custody."""

import re
import time

from . import custody as C
from .routes import decode, require


def check(pins):
    require(getattr(pins, 'window', None) and isinstance(getattr(pins, 'window_sha256', None), str)
            and re.fullmatch('[0-9a-f]{64}', pins.window_sha256), 'QUOTA_WINDOW_REQUIRED')
    window = decode(C.read(pins.window, pins.window_sha256, limit=4096))
    require(type(window) is dict and set(window) == {'schema', 'opensAt', 'closesAt'}
            and window['schema'] == 'ouf.semantic-provider-quota-window.v1'
            and type(window['opensAt']) is int and type(window['closesAt']) is int
            and 0 < window['opensAt'] < window['closesAt'], 'QUOTA_WINDOW_INVALID')
    require(window['opensAt'] <= time.time() < window['closesAt'], 'QUOTA_WINDOW_CLOSED')
