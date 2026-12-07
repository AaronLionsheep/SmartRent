import asyncio
import json
import logging
import time
from concurrent.futures import Future, wait
from unittest.mock import AsyncMock, MagicMock

import indigo  # pyright: ignore[reportMissingImports]
import pytest
from plugin import OTP, OTPEncoder
from pyotp import TOTP
from smartrent import DoorLock, LeakSensor, Thermostat

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
"""A valid base32 2FA secret"""


def make_device(type_id="lock", smartrent_id="101", states=None, **attrs):
    """An Indigo device that records the state updates made to it."""
    device = MagicMock()
    device.id = attrs.pop("id", 1)
    device.name = attrs.pop("name", "Front Door")
    device.deviceTypeId = type_id
    device.pluginProps = {"smartrent-device": smartrent_id}
    device.states = states or {}
    for key, value in attrs.items():
        setattr(device, key, value)
    return device


def make_smartrent_device(cls, device_id=101, **getters):
    """A SmartRent device of the given class, whose getters (ex: get_locked=True) return the given values."""
    smartrent_device = MagicMock(spec=cls)
    smartrent_device._device_id = device_id
    smartrent_device.get_name.return_value = f"SmartRent {device_id}"
    smartrent_device.get_online.return_value = True

    # Getters that aren't given return None, as smartrent-py does before a device's state is known
    defaults = {name: None for name in dir(cls) if name.startswith("get_") and name not in ("get_name", "get_online")}
    for name, value in (defaults | getters).items():
        getattr(smartrent_device, name).return_value = value
    return smartrent_device


def state_updates(device) -> dict:
    """The states sent with updateStatesOnServer, keyed by state id."""
    return {state["key"]: state for state in device.updateStatesOnServer.call_args.args[0]}


@pytest.fixture()
def api(plugin):
    """A connected SmartRent API with no devices."""
    plugin.api = MagicMock()
    plugin.api.get_device_list.return_value = []
    return plugin.api


class TestOTP:
    def test_str_is_current_code(self):
        assert str(OTP(SECRET)) == TOTP(SECRET).now()

    def test_encoder_generates_code(self):
        """The 2FA code is generated when the login request is sent, so it is never stale"""
        assert json.loads(json.dumps({"token": OTP(SECRET)}, cls=OTPEncoder)) == {"token": TOTP(SECRET).now()}

    def test_encoder_rejects_other_objects(self):
        with pytest.raises(TypeError):
            json.dumps({"value": object()}, cls=OTPEncoder)


class TestStartup:
    def test_missing_credentials(self, plugin, caplog):
        plugin.startup()

        assert "The email, password, and 2FA secrets are not configured!" in caplog.messages
        assert plugin.api is None


class TestShutdown:
    @pytest.fixture()
    def session(self, plugin):
        plugin._session = MagicMock()
        plugin._session.close = AsyncMock()
        return plugin._session

    def test_session_closed_when_loop_exits(self, plugin, session):
        plugin.stopThread = True
        plugin._async_thread.join(timeout=5)

        assert not plugin._async_thread.is_alive()
        session.close.assert_awaited_once()
        assert plugin._session is None

    def test_shutdown_joins_thread_and_closes_session(self, plugin, session):
        plugin.shutdown()

        assert not plugin._async_thread.is_alive()
        session.close.assert_awaited_once()

    def test_remaining_updaters_stopped(self, plugin, session):
        lock = make_smartrent_device(DoorLock)
        plugin._update_handlers = {1: (lock, lambda: None), 2: (lock, lambda: None)}

        plugin.shutdown()

        lock.stop_updater.assert_called_once()
        assert plugin._update_handlers == {}

    def test_close_error_does_not_block_shutdown(self, plugin, session):
        session.close.side_effect = RuntimeError("unreachable")

        plugin.shutdown()

        assert not plugin._async_thread.is_alive()

    def test_close_timeout_does_not_block_shutdown(self, plugin, session, monkeypatch):
        async def hang():
            await asyncio.sleep(60)

        session.close = hang
        monkeypatch.setattr("plugin.SESSION_CLOSE_TIMEOUT", 0.1)

        plugin.shutdown()

        assert not plugin._async_thread.is_alive()

    def test_without_session(self, plugin):
        plugin.shutdown()

        assert not plugin._async_thread.is_alive()

    def test_slow_thread_warns(self, plugin, caplog, monkeypatch):
        monkeypatch.setattr(plugin, "_async_thread", MagicMock(is_alive=lambda: True))

        plugin.shutdown()

        assert "The SmartRent connection did not close in time." in caplog.messages
        plugin._async_thread = None


class TestLogFailure:
    def test_exception_logged(self, plugin, caplog):
        future = Future()
        future.set_exception(RuntimeError("boom"))

        plugin._log_failure("lock 'Front Door'", future)

        assert caplog.records[-1].levelno == logging.ERROR
        assert caplog.records[-1].message == "Failed to lock 'Front Door': boom"

    def test_success_not_logged(self, plugin, caplog):
        future = Future()
        future.set_result(None)
        caplog.clear()

        plugin._log_failure("lock 'Front Door'", future)

        assert caplog.records == []

    def test_cancelled_not_logged(self, plugin, caplog):
        future = Future()
        future.cancel()
        caplog.clear()

        plugin._log_failure("lock 'Front Door'", future)

        assert caplog.records == []

    def test_run_logs_failure(self, plugin, caplog):
        async def fail():
            raise RuntimeError("boom")

        future = plugin.run(fail(), description="lock 'Front Door'")
        wait([future], timeout=5)

        # The callback runs on the asyncio thread just after the future completes
        for _ in range(50):
            if "Failed to lock 'Front Door': boom" in caplog.messages:
                break
            time.sleep(0.1)
        assert "Failed to lock 'Front Door': boom" in caplog.messages


class TestGetSmartRentDeviceForDevice:
    def test_not_connected(self, plugin, caplog):
        assert plugin.get_smartrent_device_for_device(make_device()) is None
        assert "Can't reach 'Front Door': not connected to SmartRent." in caplog.messages

    def test_found(self, plugin, api):
        lock = make_smartrent_device(DoorLock, device_id=101)
        api.get_device_list.return_value = [make_smartrent_device(DoorLock, device_id=100), lock]

        assert plugin.get_smartrent_device_for_device(make_device(smartrent_id="101")) is lock

    @pytest.mark.parametrize("smartrent_id", ["999", "", "-1", "abc"])
    def test_not_found(self, plugin, api, caplog, smartrent_id):
        api.get_device_list.return_value = [make_smartrent_device(DoorLock, device_id=101)]

        assert plugin.get_smartrent_device_for_device(make_device(smartrent_id=smartrent_id)) is None
        assert "No SmartRent device linked to 'Front Door'!" in caplog.messages


class TestUpdateLock:
    def test_locked(self, plugin):
        device = make_device("lock")
        lock = make_smartrent_device(DoorLock, get_locked=True, get_battery_level=80, get_notification=None)

        plugin.update_device_from_smartrent(device, lock)

        assert state_updates(device) == {
            "online": {"key": "online", "value": True},
            "batteryLevel": {"key": "batteryLevel", "value": 80},
            "onOffState": {"key": "onOffState", "value": True},
            "lastNotification": {"key": "lastNotification", "value": "", "uiValue": ""},
            "lastNotificationDescription": {"key": "lastNotificationDescription", "value": ""},
            "jammed": {"key": "jammed", "value": False},
        }
        device.updateStateImageOnServer.assert_called_once_with(indigo.kStateImageSel.Locked)
        device.updateStateOnServer.assert_called_once_with("lockStatus", "locked", uiValue="Locked")

    def test_unlocked(self, plugin):
        device = make_device("lock")
        lock = make_smartrent_device(DoorLock, get_locked=False, get_notification="ALARM_TYPE_22_LEVEL_1")

        plugin.update_device_from_smartrent(device, lock)

        assert state_updates(device)["onOffState"]["value"] is False
        device.updateStateImageOnServer.assert_called_once_with(indigo.kStateImageSel.Unlocked)
        device.updateStateOnServer.assert_called_once_with("lockStatus", "unlocked", uiValue="Unlocked")

    def test_notification_described(self, plugin):
        device = make_device("lock")
        lock = make_smartrent_device(DoorLock, get_locked=True, get_notification="ALARM_TYPE_21_LEVEL_1")

        plugin.update_device_from_smartrent(device, lock)

        updates = state_updates(device)
        assert updates["lastNotification"] == {
            "key": "lastNotification",
            "value": "ALARM_TYPE_21_LEVEL_1",
            "uiValue": "Locked manually (key or thumb turn)",
        }
        assert updates["lastNotificationDescription"]["value"] == "Locked manually (key or thumb turn)"

    def test_jam_warns(self, plugin, caplog):
        device = make_device("lock", states={"jammed": False})
        lock = make_smartrent_device(DoorLock, get_locked=False, get_notification="ALARM_TYPE_9_LEVEL_1")

        plugin.update_device_from_smartrent(device, lock)

        assert state_updates(device)["jammed"]["value"] is True
        assert "'Front Door' is jammed: Deadbolt jammed (while locking)" in caplog.messages

    def test_still_jammed_does_not_warn_again(self, plugin, caplog):
        device = make_device("lock", states={"jammed": True, "lastNotification": "ALARM_TYPE_9_LEVEL_1"})
        lock = make_smartrent_device(DoorLock, get_locked=False, get_notification="ALARM_TYPE_9_LEVEL_1")

        plugin.update_device_from_smartrent(device, lock)

        assert state_updates(device)["jammed"]["value"] is True
        assert not any("is jammed" in message for message in caplog.messages)

    def test_lock_operation_clears_jam(self, plugin):
        device = make_device("lock", states={"jammed": True})
        lock = make_smartrent_device(DoorLock, get_locked=True, get_notification="ALARM_TYPE_24_LEVEL_1")

        plugin.update_device_from_smartrent(device, lock)

        assert state_updates(device)["jammed"]["value"] is False

    def test_wrong_smartrent_type(self, plugin, caplog):
        device = make_device("lock")

        plugin.update_device_from_smartrent(device, make_smartrent_device(Thermostat))

        device.updateStatesOnServer.assert_not_called()
        assert (
            "The SmartRent device associated with 'Front Door' was not found to be a SmartRent Door Lock!"
            in caplog.messages
        )


class TestLockEvent:
    @staticmethod
    def make_trigger(trigger_id=1, lock="any", alarm_type="any", user_slot="", name="Trigger"):
        trigger = MagicMock()
        trigger.id = trigger_id
        trigger.name = name
        trigger.pluginTypeId = "lockEvent"
        trigger.pluginProps = {"lock": lock, "alarmType": alarm_type, "userSlot": user_slot}
        return trigger

    @staticmethod
    def make_lock(notification=None):
        lock = DoorLock(101, MagicMock())
        lock._locked = True
        lock._notification = notification
        return lock

    @staticmethod
    def notify(lock, notification):
        """Delivers a websocket notification event to a lock, as smartrent-py does."""
        asyncio.run(lock._update({"name": "notifications", "last_read_state": notification}))

    @pytest.fixture()
    def execute(self, monkeypatch):
        """The mocked indigo.trigger.execute"""
        monkeypatch.setattr(indigo, "trigger", MagicMock(), raising=False)
        return indigo.trigger.execute

    @pytest.fixture()
    def started(self, plugin, api, submitted, execute):
        """A started lock that has a stored notification, and the SmartRent lock behind it."""
        device = make_device("lock", id=7)
        lock = self.make_lock("ALARM_TYPE_19_LEVEL_3")
        api.get_device_list.return_value = [lock]
        lock.start_updater = MagicMock()
        plugin.deviceStartComm(device)
        return device, lock

    def test_trigger_start_and_stop(self, plugin):
        trigger = self.make_trigger(trigger_id=5)

        plugin.triggerStartProcessing(trigger)
        assert plugin._triggers == {5: trigger}

        plugin.triggerStopProcessing(trigger)
        assert plugin._triggers == {}

        plugin.triggerStopProcessing(trigger)
        assert plugin._triggers == {}

    @pytest.mark.parametrize(
        ("props", "device_id", "notification", "expected"),
        [
            ({"lock": "any", "alarmType": "any"}, 7, "ALARM_TYPE_19_LEVEL_3", True),
            ({"lock": "any", "alarmType": "any"}, 7, "unrecognized", True),
            ({}, 7, "ALARM_TYPE_19_LEVEL_3", True),
            ({"lock": "7", "alarmType": "19", "userSlot": "3"}, 7, "ALARM_TYPE_19_LEVEL_3", True),
            ({"lock": "7", "alarmType": "19", "userSlot": " 3 "}, 7, "ALARM_TYPE_19_LEVEL_3", True),
            ({"lock": "8", "alarmType": "19", "userSlot": "3"}, 7, "ALARM_TYPE_19_LEVEL_3", False),
            ({"lock": "7", "alarmType": "18", "userSlot": "3"}, 7, "ALARM_TYPE_19_LEVEL_3", False),
            ({"lock": "7", "alarmType": "19", "userSlot": "4"}, 7, "ALARM_TYPE_19_LEVEL_3", False),
            ({"lock": "7", "alarmType": "19", "userSlot": "0"}, 7, "ALARM_TYPE_19_LEVEL_0", True),
            ({"lock": "7", "alarmType": "19", "userSlot": ""}, 7, "ALARM_TYPE_19_LEVEL_9", True),
            ({"lock": "7", "alarmType": "19"}, 7, "ALARM_TYPE_19_LEVEL_9", True),
            ({"lock": "7", "alarmType": "19"}, 7, "unrecognized", False),
            ({"lock": "7", "alarmType": "19"}, 7, None, False),
            ({"lock": "any", "alarmType": "9"}, 7, "ALARM_TYPE_9_LEVEL_2", True),
            # The slot filter only applies to events whose level is a user code slot
            ({"lock": "any", "alarmType": "9", "userSlot": "1"}, 7, "ALARM_TYPE_9_LEVEL_2", True),
            ({"lock": "any", "alarmType": "any", "userSlot": "1"}, 7, "ALARM_TYPE_19_LEVEL_3", True),
        ],
    )
    def test_matching(self, plugin, props, device_id, notification, expected):
        assert plugin.lock_event_matches(props, device_id, notification) is expected

    def test_fires_only_matching_triggers(self, plugin, execute):
        device = make_device("lock", id=7)
        front_door_user_3 = self.make_trigger(1, lock="7", alarm_type="19", user_slot="3")
        other_user = self.make_trigger(2, lock="7", alarm_type="19", user_slot="4")
        other_lock = self.make_trigger(3, lock="8", alarm_type="19", user_slot="3")
        any_lock = self.make_trigger(4)
        for trigger in (front_door_user_3, other_user, other_lock, any_lock):
            plugin.triggerStartProcessing(trigger)

        plugin.fire_lock_event_triggers(device, "ALARM_TYPE_19_LEVEL_3")

        assert [call.args[0] for call in execute.call_args_list] == [front_door_user_3, any_lock]

    def test_stopped_trigger_does_not_fire(self, plugin, execute):
        trigger = self.make_trigger()
        plugin.triggerStartProcessing(trigger)
        plugin.triggerStopProcessing(trigger)

        plugin.fire_lock_event_triggers(make_device("lock"), "ALARM_TYPE_19_LEVEL_3")

        execute.assert_not_called()

    def test_other_trigger_types_ignored(self, plugin, execute):
        trigger = self.make_trigger()
        trigger.pluginTypeId = "somethingElse"
        plugin.triggerStartProcessing(trigger)

        plugin.fire_lock_event_triggers(make_device("lock"), "ALARM_TYPE_19_LEVEL_3")

        execute.assert_not_called()

    def test_invalid_slot_logged_and_skipped(self, plugin, execute, caplog):
        plugin.triggerStartProcessing(self.make_trigger(1, alarm_type="19", user_slot="abc", name="Bad"))
        plugin.triggerStartProcessing(self.make_trigger(2, alarm_type="19", user_slot="3"))

        plugin.fire_lock_event_triggers(make_device("lock"), "ALARM_TYPE_19_LEVEL_3")

        assert "Lock Event trigger 'Bad' has an invalid user code slot!" in caplog.messages
        assert execute.call_count == 1

    def test_device_start_does_not_fire(self, plugin, started, execute):
        """The stored notification read when a device starts isn't a new event"""
        plugin.triggerStartProcessing(self.make_trigger())
        device, lock = started
        plugin.deviceStopComm(device)
        plugin.deviceStartComm(device)

        execute.assert_not_called()
        assert state_updates(device)["lastNotification"]["value"] == "ALARM_TYPE_19_LEVEL_3"

    def test_initial_update_does_not_fire(self, plugin, execute):
        plugin.triggerStartProcessing(self.make_trigger())
        device = make_device("lock")
        lock = make_smartrent_device(DoorLock, get_locked=True, get_notification="ALARM_TYPE_19_LEVEL_3")

        plugin.update_device_from_smartrent(device, lock)

        execute.assert_not_called()

    def test_live_notification_fires(self, plugin, started, execute):
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger(lock="7", alarm_type="19", user_slot="3"))

        self.notify(lock, "ALARM_TYPE_19_LEVEL_3")
        assert execute.call_count == 1

        self.notify(lock, "ALARM_TYPE_19_LEVEL_4")
        assert execute.call_count == 1

    def test_identical_notifications_fire_twice(self, plugin, started, execute):
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger(alarm_type="22"))

        self.notify(lock, "ALARM_TYPE_22_LEVEL_1")
        self.notify(lock, "ALARM_TYPE_22_LEVEL_1")

        assert execute.call_count == 2

    def test_other_updates_do_not_fire(self, plugin, started, execute):
        """The callbacks also run for lock state events and REST fetches, which don't carry a notification"""
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger())

        asyncio.run(lock._update({"name": "locked", "last_read_state": "false"}))
        asyncio.run(lock._async_call_callbacks())

        execute.assert_not_called()

    def test_fetch_does_not_fire(self, plugin, started, execute):
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger())
        lock._fetch_state_helper(
            {
                "name": "Front Door",
                "attributes": [
                    {"name": "locked", "state": "true"},
                    {"name": "notifications", "state": "ALARM_TYPE_21_LEVEL_1"},
                ],
            }
        )

        asyncio.run(lock._async_call_callbacks())

        execute.assert_not_called()

    def test_each_device_sharing_a_lock_fires(self, plugin, started, execute):
        """Indigo devices that share one SmartRent lock each see the notification"""
        device, lock = started
        second = make_device("lock", id=8, name="Back Door")
        plugin.deviceStartComm(second)
        plugin.triggerStartProcessing(self.make_trigger(1, lock="7"))
        plugin.triggerStartProcessing(self.make_trigger(2, lock="8"))

        self.notify(lock, "ALARM_TYPE_21_LEVEL_1")

        assert sorted(call.args[0].id for call in execute.call_args_list) == [1, 2]

    def test_tracking_is_applied_once(self, plugin):
        lock = self.make_lock()

        plugin._track_notification_events(lock)
        wrapped = lock._update_parser
        plugin._track_notification_events(lock)

        assert lock._update_parser is wrapped

    def test_fires_after_states_saved(self, plugin, started, execute):
        """Trigger actions run on other threads, so they must find the new states already saved"""
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger())
        calls = MagicMock()
        calls.attach_mock(device.updateStatesOnServer, "save_states")
        calls.attach_mock(device.updateStateOnServer, "save_lock_status")
        calls.attach_mock(execute, "execute")

        self.notify(lock, "ALARM_TYPE_19_LEVEL_3")

        names = [call[0] for call in calls.mock_calls]
        assert names.count("execute") == 1
        assert names.index("execute") > names.index("save_states")
        assert names.index("execute") > names.index("save_lock_status")
        assert state_updates(device)["lastNotification"]["value"] == "ALARM_TYPE_19_LEVEL_3"

    def test_notification_state_still_updated(self, plugin, started):
        device, lock = started

        self.notify(lock, "ALARM_TYPE_22_LEVEL_1")

        assert lock.get_notification() == "ALARM_TYPE_22_LEVEL_1"
        assert state_updates(device)["lastNotification"]["value"] == "ALARM_TYPE_22_LEVEL_1"

    def test_trigger_error_does_not_break_update(self, plugin, started, execute, caplog):
        device, lock = started
        plugin.triggerStartProcessing(self.make_trigger())
        execute.side_effect = RuntimeError("boom")

        self.notify(lock, "ALARM_TYPE_22_LEVEL_1")

        assert "Failed to update 'Front Door' from SmartRent" in caplog.messages

    def test_lock_menu(self, plugin, monkeypatch):
        locks = [make_device(id=2, name="back"), make_device(id=1, name="Front")]
        devices = MagicMock()
        devices.iter.return_value = locks
        monkeypatch.setattr(indigo, "devices", devices, raising=False)

        assert plugin.get_lock_event_locks() == [("any", "Any lock"), ("2", "back"), ("1", "Front")]
        devices.iter.assert_called_once_with("self.lock")

    def test_event_menu(self, plugin):
        menu = plugin.get_lock_event_types()

        assert menu[0] == ("any", "Any event")
        assert ("19", "Unlocked at keypad") in menu
        assert ("9", "Deadbolt jammed") in menu

    @pytest.mark.parametrize("slot", ["", " ", "0", "3", " 12 "])
    def test_validate_valid_slot(self, plugin, slot):
        values = indigo.Dict({"lock": "any", "alarmType": "19", "userSlot": slot})

        assert plugin.validateEventConfigUi(values, "lockEvent", 0) is True

    @pytest.mark.parametrize("slot", ["-1", "abc", "1.5", "1 2", "\u0663"])
    def test_validate_invalid_slot(self, plugin, slot):
        values = indigo.Dict({"lock": "any", "alarmType": "19", "userSlot": slot})

        valid, returned, errors = plugin.validateEventConfigUi(values, "lockEvent", 0)

        assert valid is False
        assert returned is values
        assert "userSlot" in errors

    @pytest.mark.parametrize("alarm_type", ["any", "9", "21"])
    def test_validate_ignores_slot_for_other_events(self, plugin, alarm_type):
        """The slot field is hidden for these events, so a leftover value isn't an error"""
        values = indigo.Dict({"lock": "any", "alarmType": alarm_type, "userSlot": "abc"})

        assert plugin.validateEventConfigUi(values, "lockEvent", 0) is True


class TestUpdateThermostat:
    @staticmethod
    def make_thermostat(**getters):
        values = {
            "get_current_humidity": 45,
            "get_operating_state": "cooling",
            "get_cooling_setpoint": 74,
            "get_heating_setpoint": 68,
            "get_current_temp": 72,
            "get_fan_mode": "auto",
            "get_mode": "cool",
        }
        return make_smartrent_device(Thermostat, **(values | getters))

    def test_states(self, plugin):
        device = make_device("thermostat", name="Thermostat")

        plugin.update_device_from_smartrent(device, self.make_thermostat())

        assert {key: state["value"] for key, state in state_updates(device).items()} == {
            "online": True,
            "humidityInput1": 45,
            "hvacCoolerIsOn": True,
            "hvacHeaterIsOn": False,
            "setpointCool": 74,
            "setpointHeat": 68,
            "temperatureInput1": 72,
            "hvacFanMode": indigo.kFanMode.Auto,
            "hvacOperationMode": indigo.kHvacMode.Cool,
            "fanMode": "auto",
            "hvacMode": "cool",
        }

    @pytest.mark.parametrize(
        ("mode", "indigo_mode"),
        [
            ("cool", indigo.kHvacMode.Cool),
            ("heat", indigo.kHvacMode.Heat),
            ("aux_heat", indigo.kHvacMode.Heat),
            ("auto", indigo.kHvacMode.HeatCool),
            ("off", indigo.kHvacMode.Off),
        ],
    )
    def test_hvac_modes(self, plugin, mode, indigo_mode):
        device = make_device("thermostat")

        plugin.update_device_from_smartrent(device, self.make_thermostat(get_mode=mode))

        updates = state_updates(device)
        assert updates["hvacOperationMode"]["value"] == indigo_mode
        assert updates["hvacMode"]["value"] == mode

    def test_heating(self, plugin):
        device = make_device("thermostat")

        plugin.update_device_from_smartrent(device, self.make_thermostat(get_operating_state="heating"))

        updates = state_updates(device)
        assert updates["hvacHeaterIsOn"]["value"] is True
        assert updates["hvacCoolerIsOn"]["value"] is False

    def test_unsupported_modes_not_updated(self, plugin, caplog):
        device = make_device("thermostat", name="Thermostat")

        plugin.update_device_from_smartrent(device, self.make_thermostat(get_fan_mode="circulate", get_mode="eco"))

        updates = state_updates(device)
        assert "hvacFanMode" not in updates
        assert "hvacOperationMode" not in updates
        assert updates["fanMode"]["value"] == "circulate"
        assert updates["hvacMode"]["value"] == "eco"
        assert "Unsupported fan mode from SmartRent for 'Thermostat': circulate" in caplog.messages
        assert "Unsupported HVAC mode from SmartRent for 'Thermostat': eco" in caplog.messages

    def test_repeated_unsupported_modes_not_logged_again(self, plugin, caplog):
        device = make_device("thermostat", states={"fanMode": "circulate", "hvacMode": "eco"})

        plugin.update_device_from_smartrent(device, self.make_thermostat(get_fan_mode="circulate", get_mode="eco"))

        assert not [message for message in caplog.messages if "Unsupported" in message]

    def test_changed_unsupported_mode_logged(self, plugin, caplog):
        device = make_device("thermostat", name="Thermostat", states={"hvacMode": "eco"})

        plugin.update_device_from_smartrent(device, self.make_thermostat(get_mode="vacation"))

        assert "Unsupported HVAC mode from SmartRent for 'Thermostat': vacation" in caplog.messages

    def test_wrong_smartrent_type(self, plugin):
        device = make_device("thermostat")

        plugin.update_device_from_smartrent(device, make_smartrent_device(DoorLock))

        device.updateStatesOnServer.assert_not_called()


class TestUpdateLeakSensor:
    @pytest.mark.parametrize(
        ("active", "ui_value", "image"),
        [
            (True, "Leak", indigo.kStateImageSel.SensorTripped),
            (False, "Dry", indigo.kStateImageSel.SensorOff),
        ],
    )
    def test_states(self, plugin, active, ui_value, image):
        device = make_device("leakSensor")
        sensor = make_smartrent_device(LeakSensor, get_active=active, get_battery_level=60)

        plugin.update_device_from_smartrent(device, sensor)

        updates = state_updates(device)
        assert updates["onOffState"] == {"key": "onOffState", "value": active, "uiValue": ui_value}
        assert updates["batteryLevel"]["value"] == 60
        device.updateStateImageOnServer.assert_called_once_with(image)

    @pytest.mark.parametrize("previous", [None, True, False])
    def test_unknown_state(self, plugin, previous):
        states = {} if previous is None else {"onOffState": previous}
        device = make_device("leakSensor", states=states)
        sensor = make_smartrent_device(LeakSensor, get_active=None, get_battery_level=60)

        plugin.update_device_from_smartrent(device, sensor)

        updates = state_updates(device)
        assert updates["onOffState"] == {"key": "onOffState", "value": bool(previous), "uiValue": "Unknown"}
        assert updates["batteryLevel"]["value"] == 60
        assert updates["online"]["value"] is True
        device.updateStateImageOnServer.assert_called_once_with(indigo.kStateImageSel.NoImage)

    def test_wrong_smartrent_type(self, plugin):
        device = make_device("leakSensor")

        plugin.update_device_from_smartrent(device, make_smartrent_device(DoorLock))

        device.updateStatesOnServer.assert_not_called()


class TestUpdateDeviceFromSmartRent:
    def test_looks_up_smartrent_device(self, plugin, api):
        api.get_device_list.return_value = [make_smartrent_device(DoorLock, device_id=101, get_locked=True)]
        device = make_device("lock", smartrent_id="101")

        plugin.update_device_from_smartrent(device)

        assert state_updates(device)["onOffState"]["value"] is True

    def test_no_smartrent_device(self, plugin, api):
        device = make_device("lock", smartrent_id="999")

        plugin.update_device_from_smartrent(device)

        device.updateStatesOnServer.assert_not_called()

    def test_live_update_errors_logged(self, plugin, caplog):
        """An exception would make smartrent-py reconnect its websocket for every device"""
        device = make_device("lock")
        device.updateStatesOnServer.side_effect = RuntimeError("boom")

        plugin.handle_smartrent_update(device, make_smartrent_device(DoorLock, get_locked=True))

        assert "Failed to update 'Front Door' from SmartRent" in caplog.messages


class TestDeviceComm:
    def test_start_registers_updates(self, plugin, api, submitted):
        lock = make_smartrent_device(DoorLock, device_id=101, get_locked=True)
        api.get_device_list.return_value = [lock]
        device = make_device("lock", smartrent_id="101")

        plugin.deviceStartComm(device)
        wait(submitted, timeout=5)

        device.stateListOrDisplayStateIdChanged.assert_called_once()
        device.updateStatesOnServer.assert_called_once()
        lock.set_update_callback.assert_called_once()
        lock.start_updater.assert_called_once()

        # The registered callback updates this Indigo device
        callback = lock.set_update_callback.call_args.args[0]
        callback()
        assert device.updateStatesOnServer.call_count == 2

    def test_start_without_smartrent_device(self, plugin, api, submitted):
        device = make_device("lock", smartrent_id="999")

        plugin.deviceStartComm(device)

        assert submitted == []
        assert plugin._update_handlers == {}

    def test_stop_removes_updates(self, plugin, api, submitted):
        lock = make_smartrent_device(DoorLock, device_id=101, get_locked=True)
        api.get_device_list.return_value = [lock]
        device = make_device("lock", smartrent_id="101")
        plugin.deviceStartComm(device)
        callback = lock.set_update_callback.call_args.args[0]

        plugin.deviceStopComm(device)
        wait(submitted, timeout=5)

        lock.unset_update_callback.assert_called_once_with(callback)
        lock.stop_updater.assert_called_once()
        assert plugin._update_handlers == {}

    def test_stop_keeps_shared_updater(self, plugin, api, submitted):
        """Several Indigo devices can use one SmartRent device"""
        lock = make_smartrent_device(DoorLock, device_id=101, get_locked=True)
        api.get_device_list.return_value = [lock]
        first, second = make_device("lock", id=1), make_device("lock", id=2)
        plugin.deviceStartComm(first)
        plugin.deviceStartComm(second)

        plugin.deviceStopComm(first)
        wait(submitted, timeout=5)
        lock.stop_updater.assert_not_called()

        plugin.deviceStopComm(second)
        wait(submitted, timeout=5)
        lock.stop_updater.assert_called_once()

    def test_stop_unknown_device(self, plugin, submitted):
        plugin.deviceStopComm(make_device())

        assert submitted == []

    @pytest.mark.parametrize(("original", "updated", "changed"), [("101", "101", False), ("101", "102", True)])
    def test_comm_property_change(self, plugin, original, updated, changed):
        assert (
            plugin.didDeviceCommPropertyChange(make_device(smartrent_id=original), make_device(smartrent_id=updated))
            is changed
        )


class TestActionControlDevice:
    @pytest.fixture()
    def lock(self, api):
        lock = make_smartrent_device(DoorLock, device_id=101)
        api.get_device_list.return_value = [lock]
        return lock

    @pytest.mark.parametrize(("device_action", "locked"), [("Lock", True), ("Unlock", False)])
    def test_lock_and_unlock(self, plugin, lock, submitted, device_action, locked):
        action = MagicMock(deviceAction=getattr(indigo.kDeviceAction, device_action))

        plugin.actionControlDevice(action, make_device("lock"))
        wait(submitted, timeout=5)

        lock.async_set_locked.assert_awaited_once_with(locked)

    def test_wrong_smartrent_type(self, plugin, api, submitted, caplog):
        api.get_device_list.return_value = [make_smartrent_device(Thermostat, device_id=101)]

        plugin.actionControlDevice(MagicMock(deviceAction=indigo.kDeviceAction.Lock), make_device("lock"))

        assert submitted == []
        assert (
            "The SmartRent device associated with 'Front Door' was not found to be a SmartRent Door Lock!"
            in caplog.messages
        )

    def test_no_smartrent_device(self, plugin, api, submitted):
        plugin.actionControlDevice(MagicMock(deviceAction=indigo.kDeviceAction.Lock), make_device("lock"))

        assert submitted == []

    def test_request_status(self, plugin, lock, submitted):
        action = MagicMock(deviceAction=indigo.kUniversalAction.RequestStatus)

        plugin.actionControlUniversal(action, make_device("lock"))
        wait(submitted, timeout=5)

        lock._async_fetch_state.assert_awaited_once()


class TestActionControlThermostat:
    @pytest.fixture()
    def thermostat(self, api):
        thermostat = make_smartrent_device(Thermostat, device_id=101)
        api.get_device_list.return_value = [thermostat]
        return thermostat

    @staticmethod
    def act(plugin, thermostat_action, device_attrs=None, **attrs):
        action = MagicMock(thermostatAction=getattr(indigo.kThermostatAction, thermostat_action), **attrs)
        device = make_device("thermostat", **({"coolSetpoint": 75, "heatSetpoint": 68} | (device_attrs or {})))
        plugin.actionControlThermostat(action, device)

    @pytest.mark.parametrize(
        ("indigo_mode", "mode"),
        [
            (indigo.kHvacMode.Cool, "cool"),
            (indigo.kHvacMode.Heat, "heat"),
            (indigo.kHvacMode.HeatCool, "auto"),
            (indigo.kHvacMode.Off, "off"),
        ],
    )
    def test_set_hvac_mode(self, plugin, thermostat, submitted, indigo_mode, mode):
        self.act(plugin, "SetHvacMode", actionMode=indigo_mode)
        wait(submitted, timeout=5)

        thermostat.async_set_mode.assert_awaited_once_with(mode)

    def test_unsupported_hvac_mode(self, plugin, thermostat, submitted, caplog):
        self.act(plugin, "SetHvacMode", actionMode=indigo.kHvacMode.ProgramHeatCool)

        assert submitted == []
        assert f"Unsupported Hvac mode: {indigo.kHvacMode.ProgramHeatCool}" in caplog.messages

    @pytest.mark.parametrize(
        ("indigo_mode", "mode"), [(indigo.kFanMode.AlwaysOn, "on"), (indigo.kFanMode.Auto, "auto")]
    )
    def test_set_fan_mode(self, plugin, thermostat, submitted, indigo_mode, mode):
        self.act(plugin, "SetFanMode", actionMode=indigo_mode)
        wait(submitted, timeout=5)

        thermostat.async_set_fan_mode.assert_awaited_once_with(mode)

    def test_unsupported_fan_mode(self, plugin, thermostat, submitted, caplog):
        self.act(plugin, "SetFanMode", actionMode=99)

        assert submitted == []
        assert "Unsupported fan mode: 99" in caplog.messages

    @pytest.mark.parametrize(
        ("thermostat_action", "method", "action_value", "value"),
        [
            ("SetCoolSetpoint", "async_set_cooling_setpoint", 2, 2),
            ("SetHeatSetpoint", "async_set_heating_setpoint", 2, 2),
            ("SetCoolSetpoint", "async_set_cooling_setpoint", 68.0, 68),
            ("SetHeatSetpoint", "async_set_heating_setpoint", 68.4, 68),
            ("DecreaseCoolSetpoint", "async_set_cooling_setpoint", 2, 73),
            ("IncreaseCoolSetpoint", "async_set_cooling_setpoint", 2, 77),
            ("DecreaseHeatSetpoint", "async_set_heating_setpoint", 2, 66),
            ("IncreaseHeatSetpoint", "async_set_heating_setpoint", 2, 70),
            ("IncreaseCoolSetpoint", "async_set_cooling_setpoint", 2.0, 77),
            ("DecreaseHeatSetpoint", "async_set_heating_setpoint", 2.0, 66),
        ],
    )
    def test_setpoints(self, plugin, thermostat, submitted, thermostat_action, method, action_value, value):
        """Set actions use the action value; increase and decrease change the device's setpoint (75 cool, 68 heat).
        The setpoint sent is always a whole number."""
        self.act(plugin, thermostat_action, actionValue=action_value)
        wait(submitted, timeout=5)

        getattr(thermostat, method).assert_awaited_once_with(value)
        assert isinstance(getattr(thermostat, method).await_args.args[0], int)

    @pytest.mark.parametrize(
        ("thermostat_action", "method", "attribute", "current", "value"),
        [
            ("IncreaseCoolSetpoint", "async_set_cooling_setpoint", "coolSetpoint", 74.5, 75),
            ("DecreaseCoolSetpoint", "async_set_cooling_setpoint", "coolSetpoint", 74.5, 73),
            ("IncreaseHeatSetpoint", "async_set_heating_setpoint", "heatSetpoint", 67.6, 69),
            ("DecreaseHeatSetpoint", "async_set_heating_setpoint", "heatSetpoint", 67.6, 67),
        ],
    )
    def test_fractional_current_setpoint(
        self, plugin, thermostat, submitted, thermostat_action, method, attribute, current, value
    ):
        """Increase and decrease start from the rounded current setpoint"""
        self.act(plugin, thermostat_action, device_attrs={attribute: current}, actionValue=1.0)
        wait(submitted, timeout=5)

        getattr(thermostat, method).assert_awaited_once_with(value)

    def test_half_step_from_fractional_setpoint(self, plugin, thermostat, submitted):
        """A half step from a fractional setpoint rounds the current setpoint first, then the result, so it never drifts"""
        self.act(plugin, "IncreaseHeatSetpoint", device_attrs={"heatSetpoint": 67.5}, actionValue=0.5)
        wait(submitted, timeout=5)

        thermostat.async_set_heating_setpoint.assert_awaited_once_with(68)

    def test_wrong_smartrent_type(self, plugin, api, submitted, caplog):
        api.get_device_list.return_value = [make_smartrent_device(DoorLock, device_id=101)]

        self.act(plugin, "SetCoolSetpoint", actionValue=72)

        assert submitted == []
        assert (
            "The SmartRent device associated with 'Front Door' was not found to be a SmartRent Thermostat!"
            in caplog.messages
        )


class TestValidatePrefsConfigUi:
    @staticmethod
    def values(**values):
        return indigo.Dict({"email": "me@example.com", "password": "secret", "tfa-secret": SECRET} | values)

    def test_valid(self, plugin):
        assert plugin.validatePrefsConfigUi(self.values()) is True

    @pytest.mark.parametrize("field", ["email", "password", "tfa-secret"])
    def test_required(self, plugin, field):
        values = self.values(**{field: ""})

        is_valid, values_dict, errors = plugin.validatePrefsConfigUi(values)

        assert is_valid is False
        assert values_dict is values
        assert dict(errors) == {field: "A value is required!"}

    def test_missing_fields(self, plugin):
        _, _, errors = plugin.validatePrefsConfigUi(indigo.Dict())

        assert set(errors.keys()) == {"email", "password", "tfa-secret"}

    @pytest.mark.parametrize("secret", ["not base32!", "abc"])
    def test_invalid_tfa_secret(self, plugin, secret):
        is_valid, _, errors = plugin.validatePrefsConfigUi(self.values(**{"tfa-secret": secret}))

        assert is_valid is False
        assert errors["tfa-secret"].startswith("Invalid 2FA secret: ")

    @pytest.mark.parametrize(
        "secret",
        [
            "abcd efgh ijkl mnop qrst uvwx yz23 4567",
            "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567",
            "abcd-efgh ijkl-mnop qrst-uvwx yz23-4567",
        ],
    )
    def test_tfa_secret_normalized(self, plugin, secret):
        values = self.values(**{"tfa-secret": secret})

        assert plugin.validatePrefsConfigUi(values) is True
        assert values["tfa-secret"] == "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


class TestValidateOtherConfigUi:
    @pytest.mark.parametrize("smartrent_device", ["", "-1"])
    def test_device_requires_smartrent_device(self, plugin, smartrent_device):
        values = indigo.Dict({"smartrent-device": smartrent_device})

        is_valid, values_dict, errors = plugin.validateDeviceConfigUi(values, "lock", 0)

        assert is_valid is False
        assert values_dict is values
        assert dict(errors) == {"smartrent-device": "Select a SmartRent device."}

    def test_device_missing_smartrent_device(self, plugin):
        is_valid, _, _ = plugin.validateDeviceConfigUi(indigo.Dict(), "lock", 0)

        assert is_valid is False

    def test_device_valid(self, plugin):
        values = indigo.Dict({"smartrent-device": "101"})

        assert plugin.validateDeviceConfigUi(values, "lock", 0) == (True, values)

    def test_action_valid(self, plugin):
        assert plugin.validateActionConfigUi(indigo.Dict(), "", 0) is True

    def test_event_valid(self, plugin):
        assert plugin.validateEventConfigUi(indigo.Dict(), "", 0) is True


class TestClosedPrefsConfigUi:
    def test_cancelled(self, plugin, caplog):
        caplog.clear()

        plugin.closedPrefsConfigUi(indigo.Dict({"log-level": "debug", "email": "new@example.com"}), True)

        assert plugin.indigo_log_handler.level == logging.INFO
        assert caplog.records == []

    def test_log_level_applied(self, plugin):
        plugin.closedPrefsConfigUi(indigo.Dict({"log-level": "debug"}), False)

        assert plugin.indigo_log_handler.level == logging.DEBUG

    def test_credentials_changed(self, plugin, caplog):
        plugin.email, plugin.password, plugin.tfa_secret = "me@example.com", "secret", SECRET

        plugin.closedPrefsConfigUi(
            indigo.Dict({"email": "new@example.com", "password": "secret", "tfa-secret": SECRET}), False
        )

        assert "SmartRent credentials changed. Reload the plugin to reconnect." in caplog.messages

    def test_credentials_unchanged(self, plugin, caplog):
        plugin.email, plugin.password, plugin.tfa_secret = "me@example.com", "secret", SECRET

        plugin.closedPrefsConfigUi(
            indigo.Dict({"email": "me@example.com", "password": "secret", "tfa-secret": SECRET}), False
        )

        assert "SmartRent credentials changed. Reload the plugin to reconnect." not in caplog.messages


class TestSetLogLevel:
    @pytest.mark.parametrize(
        ("level", "handler_level"), [("debug", logging.DEBUG), ("info", logging.INFO), ("warning", logging.WARNING)]
    )
    def test_levels(self, plugin, level, handler_level):
        plugin.setLogLevel(level)

        assert plugin.indigo_log_handler.level == handler_level

    @pytest.mark.indigo_plugin_prefs({"log-level": "debug"})
    def test_saved_level_applied_at_init(self, plugin):
        assert plugin.indigo_log_handler.level == logging.DEBUG

    def test_invalid_level(self, plugin, caplog):
        plugin.setLogLevel("verbose")

        assert plugin.indigo_log_handler.level == logging.INFO
        assert "Attempted to set the log level to an unhandled value: verbose" in caplog.messages


class TestGenerate2faCode:
    def test_code_generated(self, plugin):
        values = plugin.generate_2fa_code(indigo.Dict({"tfa-secret": SECRET}))

        assert values["tfa-code"] == TOTP(SECRET).now()

    @pytest.mark.parametrize(
        "secret", ["abcd efgh ijkl mnop qrst uvwx yz23 4567", "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567"]
    )
    def test_unnormalized_secret(self, plugin, secret):
        values = plugin.generate_2fa_code(indigo.Dict({"tfa-secret": secret}))

        assert values["tfa-secret"] == "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        assert values["tfa-code"] == TOTP("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").now()

    def test_missing_secret(self, plugin):
        values, errors = plugin.generate_2fa_code(indigo.Dict({"tfa-code": "123456"}))

        assert values["tfa-code"] == ""
        assert dict(errors) == {"tfa-secret": "A value is required!"}

    def test_invalid_secret(self, plugin):
        values, errors = plugin.generate_2fa_code(indigo.Dict({"tfa-secret": "not base32!"}))

        assert values["tfa-code"] == ""
        assert errors["tfa-secret"].startswith("Invalid 2FA secret: ")


class TestGetSmartRentDevices:
    def test_not_connected(self, plugin):
        assert plugin.get_smartrent_devices("lock") == [(-1, "%%disabled:No connection to SmartRent API%%")]

    def test_none_found(self, plugin, api):
        api.get_locks.return_value = []

        assert plugin.get_smartrent_devices("lock") == [(-1, "%%disabled:No SmartRent devices found!%%")]

    def test_filtered(self, plugin, api):
        api.get_locks.return_value = [make_smartrent_device(DoorLock, device_id=101)]
        api.get_thermostats.return_value = [make_smartrent_device(Thermostat, device_id=102)]

        assert plugin.get_smartrent_devices("lock") == [(101, "SmartRent 101")]
        assert plugin.get_smartrent_devices("lock, thermostat") == [(101, "SmartRent 101"), (102, "SmartRent 102")]

    @pytest.mark.parametrize("filter", ["", " ", ","])
    def test_empty_filter_returns_all_devices(self, plugin, api, filter):
        api.get_device_list.return_value = [
            make_smartrent_device(DoorLock, device_id=101),
            make_smartrent_device(Thermostat, device_id=102),
        ]

        assert plugin.get_smartrent_devices(filter) == [(101, "SmartRent 101"), (102, "SmartRent 102")]

    @pytest.mark.parametrize(
        ("filter", "method"),
        [
            ("thermostat", "get_thermostats"),
            ("binary_switch", "get_binary_switches"),
            ("multilevel_switch", "get_multilevel_switches"),
            ("leak_sensor", "get_leak_sensors"),
            ("motion_sensor", "get_motion_sensors"),
        ],
    )
    def test_filter_types(self, plugin, api, filter, method):
        getattr(api, method).return_value = [make_smartrent_device(LeakSensor, device_id=103)]

        assert plugin.get_smartrent_devices(filter) == [(103, "SmartRent 103")]


def test_menu_changed_returns_values(plugin):
    values = indigo.Dict({"smartrent-device": "101"})

    assert plugin.menuChanged(values) is values


def test_closed_device_config_ui(plugin):
    assert plugin.closedDeviceConfigUi(indigo.Dict(), False, "lock", 1) is True
