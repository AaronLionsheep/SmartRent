import asyncio
import logging
import threading
from collections.abc import Callable, Coroutine
from concurrent.futures import Future
from functools import partial
from json import JSONEncoder, dumps
from typing import Any, TypeVar

import aiohttp
import indigo  # pyright: ignore[reportMissingImports]
from lock_notifications import (
    ALARM_TYPE_DESCRIPTIONS,
    USER_SLOT_ALARM_TYPES,
    describe_notification,
    is_jammed,
    parse_notification,
)
from more_itertools import first
from pyotp import TOTP
from smartrent import (
    DoorLock as SmartRentDoorLock,
    LeakSensor as SmartRentLeakSensor,
    Thermostat as SmartRentThermostat,
    async_login,
)
from smartrent.device import Device as SmartRentDevice
from smartrent.utils import InvalidAuthError

SESSION_CLOSE_TIMEOUT = 5
"""Seconds to wait for the SmartRent session to close"""

SHUTDOWN_TIMEOUT = 10
"""Seconds to wait for the asyncio thread to finish when shutting down"""

SMARTRENT_INDIGO_HVAC_FAN_MODES = {
    "on": indigo.kFanMode.AlwaysOn,
    "auto": indigo.kFanMode.Auto,
}
"""Mapping of SmartRent fan modes to Indigo fan modes"""

INDIGO_SMARTRENT_HVAC_FAN_MODES = {
    indigo.kFanMode.AlwaysOn: "on",
    indigo.kFanMode.Auto: "auto",
}
"""Mapping of Indigo fan modes to SmartRent fan modes"""

SMARTRENT_INDIGO_HVAC_MODES = {
    "cool": indigo.kHvacMode.Cool,
    "heat": indigo.kHvacMode.Heat,
    "aux_heat": indigo.kHvacMode.Heat,
    "auto": indigo.kHvacMode.HeatCool,
    "off": indigo.kHvacMode.Off,
}
"""Mapping of SmartRent Hvac modes to Indigo Hvac modes (aux heat is shown as Heat; see the hvacMode state)"""

INDIGO_SMARTRENT_HVAC_MODES = {
    indigo.kHvacMode.Cool: "cool",
    indigo.kHvacMode.Heat: "heat",
    indigo.kHvacMode.HeatCool: "auto",
    indigo.kHvacMode.Off: "off",
}
"""Mapping of Indigo Hvac modes to SmartRent Hvac modes"""

_T = TypeVar("_T")


def normalize_tfa_secret(secret: str | None) -> str:
    """
    Strips spaces and dashes from a 2FA secret and uppercases it.
    """
    return (secret or "").replace(" ", "").replace("-", "").upper()


class OTP:
    """A wrapper class to generate one-time-passcodes"""

    def __init__(self, secret: str):
        self._totp = TOTP(secret)

    def __str__(self):
        return self._totp.now()

    def __repr__(self):
        return str(self)


class OTPEncoder(JSONEncoder):
    """A custom JSON Encoder class that generates OTP codes at encode-time."""

    def default(self, o):
        if isinstance(o, OTP):
            return o.__str__()

        return super().default(o)


class Plugin(indigo.PluginBase):
    def __init__(self, pluginId, pluginDisplayName, pluginVersion, pluginPrefs):
        indigo.PluginBase.__init__(self, pluginId, pluginDisplayName, pluginVersion, pluginPrefs)

        self.setLogLevel(pluginPrefs.get("log-level", "info"))

        self.loop = None
        self._async_thread = None
        self.api = None
        self._session: aiohttp.ClientSession | None = None
        """The SmartRent session, closed when the asyncio loop exits"""
        self.email = None
        self.password = None
        self.tfa_secret = None
        self._update_handlers: dict[int, tuple[SmartRentDevice, Callable[[], None]]] = {}
        """Update callbacks registered for each Indigo device id, so they can be removed when the device stops"""

        self._triggers: dict[int, Any] = {}
        """Lock Event triggers that are currently enabled, keyed by trigger id"""
        self._notification_counts: dict[int, int] = {}
        """The number of notification events each Indigo lock has handled, keyed by Indigo device id"""

        self.initialize_asyncio()

    ##########################################################################
    # MARK: Plugin Lifecycle
    ##########################################################################

    def startup(self):
        """
        Called by Indigo to start the plugin.
        """
        self.logger.debug("Starting SmartRent...")

        self.email = self.pluginPrefs.get("email")
        self.password = self.pluginPrefs.get("password")
        self.tfa_secret = normalize_tfa_secret(self.pluginPrefs.get("tfa-secret"))

        # Alert when the plugin is not fully configured
        if not self.email or not self.password or not self.tfa_secret:
            self.logger.error("The email, password, and 2FA secrets are not configured!")
        else:
            self.tfa_token = OTP(self.tfa_secret)

            self.logger.info("Connecting to SmartRent API...")
            # We need a custom session that will use our loop and custom JSON serializer to generate 2FA codes when needed
            self._session = aiohttp.ClientSession(
                loop=self.loop,
                json_serialize=partial(dumps, cls=OTPEncoder),
                timeout=aiohttp.ClientTimeout(total=30),
            )
            api_login = self.run(
                async_login(
                    email=self.email,
                    password=self.password,
                    aiohttp_session=self._session,
                    tfa_token=self.tfa_token,
                )
            )

            try:
                self.api = api_login.result(timeout=60)
            except InvalidAuthError:
                self.logger.error("SmartRent rejected the login. Check your email, password, and 2FA secret.")
            except aiohttp.ClientError as e:
                self.logger.error(f"Couldn't reach SmartRent: {e}")
            except TimeoutError:
                api_login.cancel()
                self.logger.error("Timed out connecting to SmartRent.")
            except Exception:
                self.logger.exception("Unexpected error")
            else:
                self.logger.info("Successfully connected to SmartRent API!")
            finally:
                if self.api is None:
                    self.run(self._session.close())
                    self._session = None

    def shutdown(self):
        """
        Called by Indigo to shut down the plugin
        """
        self.logger.debug("Stopping SmartRent...")

        # Indigo normally sets this before calling shutdown, but the asyncio thread only cleans up once it is set
        self.stopThread = True
        self._async_thread.join(timeout=SHUTDOWN_TIMEOUT)
        if self._async_thread.is_alive():
            self.logger.warning("The SmartRent connection did not close in time.")

    ##########################################################################
    # MARK: asyncio
    ##########################################################################

    def initialize_asyncio(self):
        """
        Initializes the components to support an external asyncio loop
        """
        self.loop = asyncio.new_event_loop()

        def run():
            self.loop.run_until_complete(async_run())

        async def async_run():
            # Run forever to pick up coroutines submitted from the main thread
            while True:
                # Periodically check for the stopThread signal when the plugin is shutting down
                await asyncio.sleep(1.0)
                if self.stopThread:
                    break

            # The loop only runs while this coroutine does, so cleanup must happen here rather than in shutdown()
            await self._close_session()

        self._async_thread = threading.Thread(target=run)
        self._async_thread.start()

    async def _close_session(self) -> None:
        """
        Stops the remaining device updaters and closes the SmartRent session. Failures are logged and never raised,
        so shutdown completes even when SmartRent is unreachable.
        """
        for smartrent_device in {id(device): device for device, _ in self._update_handlers.values()}.values():
            try:
                smartrent_device.stop_updater()
            except Exception:
                self.logger.debug("Failed to stop a SmartRent updater", exc_info=True)
        self._update_handlers.clear()

        session, self._session = self._session, None
        if session is None:
            return

        try:
            await asyncio.wait_for(session.close(), timeout=SESSION_CLOSE_TIMEOUT)
        except Exception:
            self.logger.debug("Failed to close the SmartRent session", exc_info=True)

    def run(self, coro: Coroutine[Any, Any, _T], description: str | None = None) -> Future[_T]:
        """
        Runs a coroutine in the event loop from the main Indio thread on the asyncio thread.

        Parameters
        ----------
        coro: Couroutine
            The coroutine to run.

        description: str | None
            A description of the action, phrased to follow "Failed to". When provided, a failure of the coroutine is
            logged as an error. Leave unset when the caller handles the result itself.

        Returns
        -------
        future: Future
            The future reference to the running coroutine.
        """
        future = asyncio.run_coroutine_threadsafe(coro, loop=self.loop)
        if description:
            future.add_done_callback(partial(self._log_failure, description))
        return future

    def _log_failure(self, description: str, future: Future) -> None:
        """
        Logs the failure of a future started by `run`. Cancelled futures are ignored.
        """
        if future.cancelled():
            return

        if (exc := future.exception()) is not None:
            self.logger.error(f"Failed to {description}: {exc}", exc_info=exc)

    @staticmethod
    async def _call_in_loop(func: Callable[[], None]) -> None:
        """
        Calls a synchronous function inside the asyncio thread. smartrent-py's start_updater and stop_updater are
        synchronous but create and cancel asyncio tasks, so they must run on the event loop.
        """
        func()

    ##########################################################################
    # MARK: Device Lifecycle
    ##########################################################################

    def deviceStartComm(self, device):
        """
        Handles processes for starting a device. This will check dependencies, validate configurations,
        subscribe to topics, and add message handlers.

        Parameters
        ----------
        device: Device
            The device that is starting

        Returns
        -------
        started: bool
            True or false to indicate if the device was started.
        """
        self.logger.debug(f"Starting {device.name}...")

        # Pick up any states added to Devices.xml since this device was created
        device.stateListOrDisplayStateIdChanged()

        smartrent_device = self.get_smartrent_device_for_device(device)
        if not smartrent_device:
            return

        # Count notification events from here on, so the stored notification below isn't mistaken for a new one
        if isinstance(smartrent_device, SmartRentDoorLock):
            self._track_notification_events(smartrent_device)
            self._notification_counts[device.id] = self._notification_event_count(smartrent_device)

        # Update the indigo device with the current SmartRent state
        self.update_device_from_smartrent(device=device, smartrent_device=smartrent_device)

        # Update the Indigo device on each SmartRent update
        update_handler = partial(
            self.handle_smartrent_update,
            device=device,
            smartrent_device=smartrent_device,
        )
        smartrent_device.set_update_callback(update_handler)
        self._update_handlers[device.id] = (smartrent_device, update_handler)

        # Configure the SmartRent device to receive live updates
        self.run(
            self._call_in_loop(smartrent_device.start_updater),
            description=f"start live updates for '{device.name}'",
        )

    def deviceStopComm(self, device):
        """
        Handles processes for a device that has been told to stop communication.
        Cleanup happens here. This includes removing subscriptions,
        removing listeners, and not tracking this device.

        Parameters
        ----------
        device: Device
            The device that is stopping.

        Returns
        -------
        stopped:
            True or false to indicate if the device was stopped.
        """
        self.logger.debug(f"Stopping {device.name}...")

        entry = self._update_handlers.pop(device.id, None)
        if entry is None:
            return

        smartrent_device, update_handler = entry
        smartrent_device.unset_update_callback(update_handler)

        # Several Indigo devices can share one SmartRent device, so only stop its updater once nothing else uses it
        if not any(other is smartrent_device for other, _ in self._update_handlers.values()):
            self.run(
                self._call_in_loop(smartrent_device.stop_updater),
                description=f"stop live updates for '{device.name}'",
            )

    def didDeviceCommPropertyChange(self, original_device, updated_device):
        """
        This method gets called by the default implementation of deviceUpdated() to determine if
        any of the properties needed for device communication (or any other change requires a
        device to be stopped and restarted). The default implementation checks for any changes to
        properties. You can implement your own to provide more granular results. For instance, if
        your device requires 4 parameters, but only 2 of those parameters requires that you restart
        the device, then you can check to see if either of those changed. If they didn't then you
        can just return False and your device won't be restarted (via deviceStopComm()/deviceStartComm() calls).

        Parameters
        ----------
        original_device: Device
            The device before updates.

        updated_device: Device
            The device after updates.

        Returns
        -------
        changed: bool
            True or false whether the device had the communication properties changed.
        """
        return original_device.pluginProps.get("smartrent-device") != updated_device.pluginProps.get("smartrent-device")

    ##########################################################################
    # MARK: Device Actions
    ##########################################################################

    def actionControlDevice(self, action, device):
        """
        Handles an action being performed on the device.

        :param action: The action that occurred.
        :param device: The device that was acted on.
        :return: None
        """
        smartrent_device = self.get_smartrent_device_for_device(device)
        if not smartrent_device:
            return

        if device.deviceTypeId == "lock":
            # lock devices can only be represented by the SmartRent DoorLock class
            if not isinstance(smartrent_device, SmartRentDoorLock):
                self.logger.error(
                    f"The SmartRent device associated with '{device.name}' was not found to be a SmartRent Door Lock!"
                )
                return

            if action.deviceAction == indigo.kDeviceAction.Lock:
                self.run(smartrent_device.async_set_locked(True), description=f"lock '{device.name}'")

            elif action.deviceAction == indigo.kDeviceAction.Unlock:
                self.run(smartrent_device.async_set_locked(False), description=f"unlock '{device.name}'")

    def actionControlUniversal(self, action, device):
        """
        Handles an action being performed on the device.

        :param action: The action that occurred.
        :param device: The device that was acted on.
        :return: None
        """
        smartrent_device = self.get_smartrent_device_for_device(device)
        if not smartrent_device:
            return

        if action.deviceAction == indigo.kUniversalAction.RequestStatus:
            self.run(smartrent_device._async_fetch_state(), description=f"request status of '{device.name}'")

    def actionControlThermostat(self, action, device):
        """
        Handles a thermostat-related action being performed on a device.

        :param action: The action being performed.
        :param device: The device the action was performed on.
        :return: None
        """
        smartrent_device = self.get_smartrent_device_for_device(device)
        if not smartrent_device:
            return

        if not isinstance(smartrent_device, SmartRentThermostat):
            self.logger.error(
                f"The SmartRent device associated with '{device.name}' was not found to be a SmartRent Thermostat!"
            )
            return

        if action.thermostatAction == indigo.kThermostatAction.SetHvacMode:
            if mode := INDIGO_SMARTRENT_HVAC_MODES.get(action.actionMode):
                self.run(
                    smartrent_device.async_set_mode(mode),
                    description=f"set HVAC mode of '{device.name}' to {mode}",
                )
            else:
                self.logger.warning(f"Unsupported Hvac mode: {action.actionMode}")

        elif action.thermostatAction == indigo.kThermostatAction.SetFanMode:
            if mode := INDIGO_SMARTRENT_HVAC_FAN_MODES.get(action.actionMode):
                self.run(
                    smartrent_device.async_set_fan_mode(mode),
                    description=f"set fan mode of '{device.name}' to {mode}",
                )
            else:
                self.logger.warning(f"Unsupported fan mode: {action.actionMode}")

        elif (setpoint := self.setpoint_for_action(device, action)) is not None:
            kind, value = setpoint
            setter = (
                smartrent_device.async_set_cooling_setpoint
                if kind == "cool"
                else smartrent_device.async_set_heating_setpoint
            )
            self.run(
                setter(value),
                description=f"set {kind} setpoint of '{device.name}' to {value}",
            )

    @staticmethod
    def round_setpoint(value: float) -> int:
        """SmartRent thermostats use whole degrees, so send setpoints as integers (e.g. "68", not "68.0")."""
        return int(round(value))

    @classmethod
    def setpoint_for_action(cls, device, action) -> tuple[str, int] | None:
        """Returns ("cool" | "heat", whole-degree setpoint) for a setpoint action, or None for other actions."""
        kinds = indigo.kThermostatAction
        # action -> (kind, sign); sign is None for Set and +1/-1 for Increase/Decrease from the current setpoint
        table = {
            kinds.SetCoolSetpoint: ("cool", None),
            kinds.SetHeatSetpoint: ("heat", None),
            kinds.IncreaseCoolSetpoint: ("cool", 1),
            kinds.DecreaseCoolSetpoint: ("cool", -1),
            kinds.IncreaseHeatSetpoint: ("heat", 1),
            kinds.DecreaseHeatSetpoint: ("heat", -1),
        }
        if action.thermostatAction not in table:
            return None
        kind, sign = table[action.thermostatAction]
        if sign is None:
            return kind, cls.round_setpoint(action.actionValue)
        current = cls.round_setpoint(device.coolSetpoint if kind == "cool" else device.heatSetpoint)
        return kind, cls.round_setpoint(current + sign * action.actionValue)

    ##########################################################################
    # MARK: SmartRent
    ##########################################################################

    def get_smartrent_device_for_device(self, device) -> SmartRentDevice | None:
        """
        Gets the associated SmartRent Device instance for the Indigo device.

        Parameters
        ----------
        device: indigo.Device
            The indigo device to lookup.

        Returns
        -------
        device: SmartRentDevice | None
            The associated SmartRent device. None is returned when no SmartRent device is associated.
        """
        if self.api is None:
            self.logger.error(f"Can't reach '{device.name}': not connected to SmartRent.")
            return None

        try:
            smartrent_device_id = int(device.pluginProps.get("smartrent-device", 0))
        except ValueError:
            smartrent_device_id = 0

        # Get the first SmartRent device that matches the desired id
        smartrent_device = first(
            (d for d in self.api.get_device_list() if d._device_id == smartrent_device_id),
            default=None,
        )

        if smartrent_device is None:
            self.logger.error(f"No SmartRent device linked to '{device.name}'!")

        return smartrent_device

    def handle_smartrent_update(self, device, smartrent_device: SmartRentDevice):
        """
        Callback for live SmartRent updates.

        smartrent-py runs update callbacks inside its websocket loop and treats any exception as a broken connection,
        dropping and reconnecting the websocket for every device. Errors are logged here instead so one failing device
        can't interrupt updates for the others.
        """
        try:
            notification_event = False
            if isinstance(smartrent_device, SmartRentDoorLock):
                count = self._notification_event_count(smartrent_device)
                notification_event = count != self._notification_counts.get(device.id, count)
                self._notification_counts[device.id] = count

            self.update_device_from_smartrent(device=device, smartrent_device=smartrent_device)

            # Fire after the states are saved, so a trigger's actions see the lock's new state and notification
            if notification_event and device.deviceTypeId == "lock":
                self.fire_lock_event_triggers(device, smartrent_device.get_notification())
        except Exception:
            self.logger.exception(f"Failed to update '{device.name}' from SmartRent")

    def update_device_from_smartrent(self, device, smartrent_device: SmartRentDevice | None = None):
        """
        Update the indigo device from the SmartRent API.
        """
        smartrent_device = smartrent_device or self.get_smartrent_device_for_device(device)
        if not smartrent_device:
            return

        _updated_data = {
            key: value
            for key, value in vars(smartrent_device).items()
            if key not in ["_client", "_update_callback_funcs"]
        }
        self.logger.debug(f"Received device update: {_updated_data}")

        state_updates = {"online": smartrent_device.get_online()}
        ui_values: dict[str, str] = {}

        if device.deviceTypeId == "thermostat":
            if not isinstance(smartrent_device, SmartRentThermostat):
                self.logger.error(
                    f"The SmartRent device associated with '{device.name}' was not found to be a SmartRent Thermostat!"
                )
                return

            state_updates.update(
                {
                    "humidityInput1": smartrent_device.get_current_humidity(),
                    "hvacCoolerIsOn": smartrent_device.get_operating_state() == "cooling",
                    "hvacHeaterIsOn": smartrent_device.get_operating_state() == "heating",
                    "setpointCool": smartrent_device.get_cooling_setpoint(),
                    "setpointHeat": smartrent_device.get_heating_setpoint(),
                    "temperatureInput1": smartrent_device.get_current_temp(),
                }
            )

            # Always keep the raw SmartRent values; only warn about unsupported values when they change
            fan_mode = smartrent_device.get_fan_mode()
            state_updates["fanMode"] = fan_mode or ""
            if fan_mode in SMARTRENT_INDIGO_HVAC_FAN_MODES:
                state_updates["hvacFanMode"] = SMARTRENT_INDIGO_HVAC_FAN_MODES[fan_mode]
            elif fan_mode != device.states.get("fanMode"):
                self.logger.warning(f"Unsupported fan mode from SmartRent for '{device.name}': {fan_mode}")

            # Only update HVAC modes that map to Indigo HVAC modes
            hvac_mode = smartrent_device.get_mode()
            state_updates["hvacMode"] = hvac_mode or ""
            if hvac_mode in SMARTRENT_INDIGO_HVAC_MODES:
                state_updates["hvacOperationMode"] = SMARTRENT_INDIGO_HVAC_MODES[hvac_mode]
            elif hvac_mode != device.states.get("hvacMode"):
                self.logger.warning(f"Unsupported HVAC mode from SmartRent for '{device.name}': {hvac_mode}")

        elif device.deviceTypeId == "lock":
            if not isinstance(smartrent_device, SmartRentDoorLock):
                self.logger.error(
                    f"The SmartRent device associated with '{device.name}' was not found to be a SmartRent Door Lock!"
                )
                return

            state_updates.update(
                {
                    "batteryLevel": smartrent_device.get_battery_level(),
                    "onOffState": smartrent_device.get_locked(),
                }
            )

            notification = smartrent_device.get_notification() or ""
            description = describe_notification(notification)
            if notification != device.states.get("lastNotification"):
                self.logger.debug(f"'{device.name}' notification: {notification!r} ({description})")
            state_updates["lastNotification"] = notification
            ui_values["lastNotification"] = description
            state_updates["lastNotificationDescription"] = description

            was_jammed = bool(device.states.get("jammed", False))
            jammed = is_jammed(notification, currently_jammed=was_jammed)
            if jammed and not was_jammed:
                self.logger.warning(f"'{device.name}' is jammed: {description}")
            state_updates["jammed"] = jammed

            if smartrent_device.get_locked():
                device.updateStateImageOnServer(indigo.kStateImageSel.Locked)
                device.updateStateOnServer("lockStatus", "locked", uiValue="Locked")
            else:
                device.updateStateImageOnServer(indigo.kStateImageSel.Unlocked)
                device.updateStateOnServer("lockStatus", "unlocked", uiValue="Unlocked")

        elif device.deviceTypeId == "leakSensor":
            if not isinstance(smartrent_device, SmartRentLeakSensor):
                self.logger.error(
                    f"The SmartRent device associated with '{device.name}' was not found to be a SmartRent Leak Sensor!"
                )
                return

            state_updates["batteryLevel"] = smartrent_device.get_battery_level()
            self.update_binary_sensor_state(
                device,
                smartrent_device.get_active(),
                state_updates,
                ui_values,
                active_ui_value="Leak",
                inactive_ui_value="Dry",
                active_image=indigo.kStateImageSel.SensorTripped,
                inactive_image=indigo.kStateImageSel.SensorOff,
            )

        device.updateStatesOnServer(
            [
                {"key": key, "value": value, "uiValue": ui_values[key]}
                if key in ui_values
                else {"key": key, "value": value}
                for key, value in state_updates.items()
            ]
        )

    def update_binary_sensor_state(
        self,
        device,
        active,
        state_updates,
        ui_values,
        active_ui_value,
        inactive_ui_value,
        active_image,
        inactive_image,
    ):
        """
        Queues the `onOffState` update of a binary sensor (ex: leak, motion) and sets its state image.

        SmartRent reports None until a sensor's state is known. That is shown as "Unknown" with no state image instead
        of as inactive, since a false "Dry" or "No Motion" would be misleading. Indigo ties a UI value to a state value,
        so `onOffState` is re-sent with its current value (False if it never had one) rather than a guessed one.
        """
        if active is None:
            state_updates["onOffState"] = bool(device.states.get("onOffState", False))
            ui_values["onOffState"] = "Unknown"
            device.updateStateImageOnServer(indigo.kStateImageSel.NoImage)
            return

        active = bool(active)
        state_updates["onOffState"] = active
        ui_values["onOffState"] = active_ui_value if active else inactive_ui_value
        device.updateStateImageOnServer(active_image if active else inactive_image)

    ##########################################################################
    # MARK: Triggers
    ##########################################################################

    def triggerStartProcessing(self, trigger):
        """
        Called by Indigo when a trigger is enabled or created.
        """
        self._triggers[trigger.id] = trigger

    def triggerStopProcessing(self, trigger):
        """
        Called by Indigo when a trigger is disabled or deleted.
        """
        self._triggers.pop(trigger.id, None)

    @staticmethod
    def _track_notification_events(smartrent_device: SmartRentDoorLock):
        """
        Counts the notification events a SmartRent lock receives.

        smartrent-py calls a device's update callbacks after every websocket event for it (locked, notifications, ...)
        and after REST fetches that changed anything, and the callbacks get no information about which one happened.
        The notification is stored as a plain string, so a repeated notification looks identical to the previous one.
        ``_update_parser`` is the only place a websocket ``notifications`` event is seen, so it is wrapped to count
        them. A callback that finds a higher count than last time carries a new notification, even a repeated one.
        """
        if getattr(smartrent_device, "_notification_events_tracked", False):
            return

        update_parser = smartrent_device._update_parser

        def counting_update_parser(event):
            if isinstance(event, dict) and event.get("name") == "notifications":
                smartrent_device._notification_events = getattr(smartrent_device, "_notification_events", 0) + 1
            return update_parser(event)

        smartrent_device._update_parser = counting_update_parser
        smartrent_device._notification_events_tracked = True

    @staticmethod
    def _notification_event_count(smartrent_device: SmartRentDevice) -> int:
        return getattr(smartrent_device, "_notification_events", 0)

    @staticmethod
    def lock_event_matches(props, device_id: int, notification: str | None) -> bool:
        """
        Determines whether a notification from a lock matches the filters of a Lock Event trigger.
        """
        lock = props.get("lock", "any")
        if lock not in ("any", "", None) and str(lock) != str(device_id):
            return False

        wanted_type = props.get("alarmType", "any")
        if wanted_type in ("any", "", None):
            return True

        parsed = parse_notification(notification)
        if parsed is None or str(parsed.alarm_type) != str(wanted_type):
            return False

        wanted_slot = str(props.get("userSlot", "")).strip()
        if wanted_slot and parsed.alarm_type in USER_SLOT_ALARM_TYPES:
            return parsed.alarm_level == int(wanted_slot)

        return True

    def fire_lock_event_triggers(self, device, notification: str | None):
        """
        Executes every enabled Lock Event trigger that matches a notification from a lock.
        """
        for trigger in list(self._triggers.values()):
            if trigger.pluginTypeId != "lockEvent":
                continue

            try:
                matches = self.lock_event_matches(trigger.pluginProps, device.id, notification)
            except ValueError:
                self.logger.error(f"Lock Event trigger '{trigger.name}' has an invalid user code slot!")
                continue

            if matches:
                self.logger.debug(f"'{device.name}' notification {notification!r} fired trigger '{trigger.name}'")
                indigo.trigger.execute(trigger)

    def get_lock_event_locks(self, filter="", valuesDict=None, typeId="", targetId=0):
        """
        Gets the menu of locks for the Lock Event trigger.
        """
        locks = sorted(
            ((str(lock.id), lock.name) for lock in indigo.devices.iter("self.lock")), key=lambda lock: lock[1].lower()
        )
        return [("any", "Any lock"), *locks]

    def get_lock_event_types(self, filter="", valuesDict=None, typeId="", targetId=0):
        """
        Gets the menu of events for the Lock Event trigger.
        """
        return [("any", "Any event")] + [
            (str(alarm_type), name) for alarm_type, name in ALARM_TYPE_DESCRIPTIONS.items()
        ]

    ##########################################################################
    # MARK: UI Validation
    ##########################################################################

    def validatePrefsConfigUi(self, valuesDict):
        """
        Validates the plugin preferences Config UI.

        :param valuesDict:
        :return: Tuple of the form (valid, valuesDict, errors)
        """
        errors = indigo.Dict()

        # Ensure an email, password, and 2fa secret were provided
        if "tfa-secret" in valuesDict:
            valuesDict["tfa-secret"] = normalize_tfa_secret(valuesDict["tfa-secret"])

        required_fields = ["email", "password", "tfa-secret"]
        for field in required_fields:
            if len(valuesDict.get(field, "")) == 0:
                errors[field] = "A value is required!"

        if "tfa-secret" not in errors:
            try:
                TOTP(valuesDict["tfa-secret"]).now()
            except ValueError as e:
                errors["tfa-secret"] = f"Invalid 2FA secret: {e}"

        if len(errors) == 0:
            return True
        else:
            return False, valuesDict, errors

    def validateDeviceConfigUi(self, valuesDict, typeId, devId):
        """
        Validates a device config.

        :param valuesDict: The values in the Config UI.
        :param typeId: the device type as specified in the type attribute.
        :param devId: The id of the device (0 if a new device).
        :return: True if the config is valid, otherwise False with an error dict.
        """
        if valuesDict.get("smartrent-device", "") in ("", "-1"):
            errors = indigo.Dict()
            errors["smartrent-device"] = "Select a SmartRent device."
            return False, valuesDict, errors
        return True, valuesDict

    def validateActionConfigUi(self, valuesDict, typeId, deviceId):
        """
        Validates an action config UI.

        :param valuesDict: The values in the UI.
        :param typeId:
        :param deviceId:
        :return: True or false based on the validity of the data.
        """
        errors = indigo.Dict()

        if len(errors) == 0:
            return True
        else:
            return False, valuesDict, errors

    def validateEventConfigUi(self, valuesDict, typeId, eventId):
        """
        Validates an event config UI.

        :param valuesDict: the dictionary of values currently specified in the dialog
        :param typeId: event type specified in the type attribute
        :param eventId: the unique event ID for the event being edited (or 0 of it's a new event)
        :return: True or false based on the validity of the data
        """
        errors = indigo.Dict()

        if typeId == "lockEvent":
            slot = str(valuesDict.get("userSlot", "")).strip()
            if slot and valuesDict.get("alarmType") in {str(t) for t in USER_SLOT_ALARM_TYPES}:
                if not (slot.isascii() and slot.isdigit()):
                    errors["userSlot"] = "The user code slot must be a whole number, 0 or greater."

        if len(errors) == 0:
            return True
        else:
            return False, valuesDict, errors

    ##########################################################################
    # MARK: UI Close
    ##########################################################################

    def closedDeviceConfigUi(self, valuesDict, userCancelled, typeId, devId):
        return True

    def closedPrefsConfigUi(self, valuesDict, userCancelled):
        """
        Handler for the closing of a configuration UI.

        :param valuesDict: The values in the config.
        :param userCancelled: True or false to indicate if the config was cancelled.
        :return:
        """
        if userCancelled:
            return

        self.setLogLevel(valuesDict.get("log-level", "info"))

        if (
            valuesDict.get("email") != self.email
            or valuesDict.get("password") != self.password
            or valuesDict.get("tfa-secret") != self.tfa_secret
        ):
            self.logger.info("SmartRent credentials changed. Reload the plugin to reconnect.")

    ##########################################################################
    # MARK: Utilities
    ##########################################################################

    def setLogLevel(self, level):
        """
        Helper method to set the logging level.

        :param level: Expected to be a string with a valid log level.
        :return: None
        """
        valid_log_levels = ["debug", "info", "warning"]
        if level not in valid_log_levels:
            self.logger.error(f"Attempted to set the log level to an unhandled value: {level}")

        if level == "debug":
            self.indigo_log_handler.setLevel(logging.DEBUG)
            self.logger.debug("Log level set to debug")
        elif level == "info":
            self.indigo_log_handler.setLevel(logging.INFO)
            self.logger.info("Log level set to info")
        elif level == "warning":
            self.indigo_log_handler.setLevel(logging.WARNING)
            self.logger.warning("Log level set to warning")

    ##########################################################################
    # MARK: Callbacks
    ##########################################################################

    def menuChanged(self, valuesDict):
        """
        Dummy function used to update a ConfigUI dynamic menu

        :return: the values currently in the ConfigUI
        """
        return valuesDict

    def generate_2fa_code(self, valuesDict):
        """
        Callback to check if the 2FA secret generates the expected code.
        """
        valuesDict["tfa-code"] = ""
        secret = normalize_tfa_secret(valuesDict.get("tfa-secret", ""))
        if secret:
            valuesDict["tfa-secret"] = secret

        errors = indigo.Dict()
        if not secret:
            errors["tfa-secret"] = "A value is required!"
            return valuesDict, errors

        try:
            valuesDict["tfa-code"] = TOTP(secret).now()
        except ValueError as e:
            errors["tfa-secret"] = f"Invalid 2FA secret: {e}"
            return valuesDict, errors

        return valuesDict

    ##########################################################################
    # MARK: List Generators
    ##########################################################################

    def get_smartrent_devices(self, filter="", valuesDict=None, typeId="", targetId=0):
        """
        Gets SmartRent devices.
        """
        if self.api is None:
            return [(-1, "%%disabled:No connection to SmartRent API%%")]

        filters = [item.strip() for item in filter.split(",") if item.strip()]
        devices: list[SmartRentDevice] = []

        if not filters:
            devices.extend(self.api.get_device_list())
        else:
            if "lock" in filters:
                devices.extend(self.api.get_locks())
            if "thermostat" in filters:
                devices.extend(self.api.get_thermostats())
            if "binary_switch" in filters:
                devices.extend(self.api.get_binary_switches())
            if "multilevel_switch" in filters:
                devices.extend(self.api.get_multilevel_switches())
            if "leak_sensor" in filters:
                devices.extend(self.api.get_leak_sensors())
            if "motion_sensor" in filters:
                devices.extend(self.api.get_motion_sensors())

        if len(devices) == 0:
            return [(-1, "%%disabled:No SmartRent devices found!%%")]

        return [(device._device_id, device.get_name()) for device in devices]
