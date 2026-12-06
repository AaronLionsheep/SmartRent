import pytest
from lock_notifications import LockNotification, describe_notification, is_jammed, parse_notification


class TestParseNotification:
    def test_alarm_report(self):
        assert parse_notification("ALARM_TYPE_21_LEVEL_1") == LockNotification(alarm_type=21, alarm_level=1)

    @pytest.mark.parametrize(
        "notification",
        [
            None,
            "",
            "LOCKED",
            "ALARM_TYPE_21",
            "ALARM_TYPE_X_LEVEL_1",
            "ALARM_TYPE_21_LEVEL_1 ",
            "alarm_type_21_level_1",
        ],
    )
    def test_unrecognized_format(self, notification):
        assert parse_notification(notification) is None


class TestDescribeNotification:
    @pytest.mark.parametrize(
        ("notification", "description"),
        [
            # The level describes how the event happened
            ("ALARM_TYPE_9_LEVEL_1", "Deadbolt jammed (while locking)"),
            ("ALARM_TYPE_9_LEVEL_2", "Deadbolt jammed (while unlocking)"),
            ("ALARM_TYPE_21_LEVEL_2", "Locked manually (touch to lock)"),
            ("ALARM_TYPE_22_LEVEL_2", "Unlocked manually (inside button)"),
            ("ALARM_TYPE_161_LEVEL_2", "Tamper alarm (front cover removed)"),
            # The level is a user code slot, where 0 has a special meaning for some alarm types
            ("ALARM_TYPE_19_LEVEL_3", "Unlocked at keypad (user 3)"),
            ("ALARM_TYPE_18_LEVEL_0", "Locked at keypad (master code)"),
            ("ALARM_TYPE_33_LEVEL_0", "User code deleted (all codes)"),
            ("ALARM_TYPE_112_LEVEL_0", "User code added or changed (programming code)"),
            ("ALARM_TYPE_131_LEVEL_0", "Disabled user code entered (user 0)"),
            # The level is a battery percentage or an attempt count
            ("ALARM_TYPE_167_LEVEL_15", "Low battery (15%)"),
            ("ALARM_TYPE_168_LEVEL_5", "Critical battery (5%)"),
            ("ALARM_TYPE_160_LEVEL_2", "Invalid code entered (attempt 2)"),
            # The level adds nothing, or isn't known for the alarm type
            ("ALARM_TYPE_24_LEVEL_1", "Locked remotely"),
            ("ALARM_TYPE_27_LEVEL_1", "Auto re-locked"),
            ("ALARM_TYPE_21_LEVEL_9", "Locked manually"),
        ],
    )
    def test_known_alarm_type(self, notification, description):
        assert describe_notification(notification) == description

    @pytest.mark.parametrize("notification", ["ALARM_TYPE_99_LEVEL_1", "LOCKED", "something else"])
    def test_unknown_notification_unchanged(self, notification):
        """Brands with other codes still show what SmartRent reported"""
        assert describe_notification(notification) == notification

    @pytest.mark.parametrize("notification", [None, ""])
    def test_no_notification(self, notification):
        assert describe_notification(notification) == ""


class TestIsJammed:
    @pytest.mark.parametrize("notification", ["ALARM_TYPE_9_LEVEL_1", "ALARM_TYPE_17_LEVEL_0"])
    @pytest.mark.parametrize("currently_jammed", [False, True])
    def test_jam_sets_jammed(self, notification, currently_jammed):
        assert is_jammed(notification, currently_jammed=currently_jammed) is True

    @pytest.mark.parametrize("alarm_type", [18, 19, 21, 22, 24, 25, 27])
    def test_lock_operation_clears_jammed(self, alarm_type):
        assert is_jammed(f"ALARM_TYPE_{alarm_type}_LEVEL_1", currently_jammed=True) is False

    @pytest.mark.parametrize("notification", [None, "", "LOCKED", "ALARM_TYPE_167_LEVEL_15", "ALARM_TYPE_99_LEVEL_1"])
    @pytest.mark.parametrize("currently_jammed", [False, True])
    def test_other_notifications_keep_state(self, notification, currently_jammed):
        assert is_jammed(notification, currently_jammed=currently_jammed) is currently_jammed
