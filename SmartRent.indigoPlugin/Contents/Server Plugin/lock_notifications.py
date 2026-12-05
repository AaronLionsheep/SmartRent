"""
Decoding of SmartRent door lock notifications.

SmartRent reports a lock's Z-Wave Alarm Report as ``ALARM_TYPE_<type>_LEVEL_<level>``, with both numbers in decimal.
The meanings below follow Yale's Z-Wave System Integrator's Guide (Alarm Reports table). Other brands mostly share
these legacy codes, but some differ, so unknown values are passed through unchanged.
"""

import re
from typing import NamedTuple

_NOTIFICATION_PATTERN = re.compile(r"^ALARM_TYPE_(\d+)_LEVEL_(\d+)$")

JAM_ALARM_TYPES = frozenset({9, 17})
"""Alarm types reported when the lock jams"""

LOCK_OPERATION_ALARM_TYPES = frozenset({18, 19, 21, 22, 24, 25, 27})
"""Alarm types reported when the lock successfully locks or unlocks"""

ALARM_TYPE_DESCRIPTIONS = {
    9: "Deadbolt jammed",
    17: "Keypad lock jammed",
    18: "Locked at keypad",
    19: "Unlocked at keypad",
    21: "Locked manually",
    22: "Unlocked manually",
    24: "Locked remotely",
    25: "Unlocked remotely",
    27: "Auto re-locked",
    33: "User code deleted",
    112: "User code added or changed",
    113: "Duplicate user code",
    130: "Lock clock needs to be set",
    131: "Disabled user code entered",
    132: "User code entered outside its schedule",
    160: "Invalid code entered",
    161: "Tamper alarm",
    167: "Low battery",
    168: "Critical battery",
}
"""Descriptions of known alarm types"""

_ALARM_LEVEL_DETAILS = {
    9: {1: "while locking", 2: "while unlocking"},
    21: {1: "key or thumb turn", 2: "touch to lock", 3: "inside button"},
    22: {1: "key or thumb turn", 2: "inside button"},
    161: {1: "too many keypad attempts", 2: "front cover removed"},
}
"""Descriptions of alarm levels for alarm types where the level describes how the event happened"""

_USER_SLOT_ALARM_TYPES = frozenset({18, 19, 33, 112, 113, 131, 132})
"""Alarm types where the level is a user code slot"""


class LockNotification(NamedTuple):
    alarm_type: int
    alarm_level: int


def parse_notification(notification: str | None) -> LockNotification | None:
    """
    Parses a SmartRent lock notification.

    Returns None when the notification isn't in the ``ALARM_TYPE_<type>_LEVEL_<level>`` format.
    """
    match = _NOTIFICATION_PATTERN.match(notification or "")
    if not match:
        return None

    return LockNotification(alarm_type=int(match.group(1)), alarm_level=int(match.group(2)))


def describe_notification(notification: str | None) -> str:
    """
    Describes a SmartRent lock notification in plain language.

    Notifications that can't be decoded are returned unchanged.
    """
    parsed = parse_notification(notification)
    if parsed is None or parsed.alarm_type not in ALARM_TYPE_DESCRIPTIONS:
        return notification or ""

    alarm_type, level = parsed
    description = ALARM_TYPE_DESCRIPTIONS[alarm_type]

    if alarm_type in _USER_SLOT_ALARM_TYPES:
        if level == 0 and alarm_type in (18, 19):
            detail = "master code"
        elif level == 0 and alarm_type == 33:
            detail = "all codes"
        elif level == 0 and alarm_type == 112:
            detail = "programming code"
        else:
            detail = f"user {level}"
    elif alarm_type in (167, 168):
        detail = f"{level}%"
    elif alarm_type == 160:
        detail = f"attempt {level}"
    else:
        detail = _ALARM_LEVEL_DETAILS.get(alarm_type, {}).get(level)

    return f"{description} ({detail})" if detail else description


def is_jammed(notification: str | None, currently_jammed: bool) -> bool:
    """
    Determines whether the lock is jammed after a notification.

    A jam notification sets the jammed state, and a successful lock or unlock clears it. Any other notification leaves
    it unchanged.
    """
    parsed = parse_notification(notification)
    if parsed is None:
        return currently_jammed

    if parsed.alarm_type in JAM_ALARM_TYPES:
        return True

    if parsed.alarm_type in LOCK_OPERATION_ALARM_TYPES:
        return False

    return currently_jammed
