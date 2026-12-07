# SmartRent for Indigo

An [Indigo](https://www.indigodomo.com) plugin that brings your [SmartRent](https://smartrent.com) apartment devices into your Indigo home automation setup. Once connected, your SmartRent door locks, thermostats and leak sensors show up as native Indigo devices, so you can control them from Indigo, Control Pages, triggers, schedules and Action Groups, and they stay in sync with live updates from SmartRent.

## Features

- **Door locks**: lock and unlock, live locked/unlocked status with the matching lock icon, battery level, the lock's last notification (such as how it was operated), and online status.
- **Thermostats**: set HVAC mode (Heat, Cool, Auto, Off), fan mode (Auto or Always On), heat and cool setpoints (including increase/decrease), with live temperature, humidity, heating/cooling state, and online status.
- **Leak sensors**: live leak/dry status with the matching sensor icon, battery level, and online status.
- **Live updates**: device state is pushed from SmartRent as it changes, so Indigo reflects changes made in the SmartRent app or at the device itself.
- **Two-factor authentication**: the plugin generates SmartRent 2FA codes automatically from your authenticator secret, so it can log in unattended.

## Requirements

- Indigo 2023.2 or later (the plugin targets Indigo Server API 3.4 and Python 3.11+).
- A SmartRent resident account with **two-factor authentication enabled through an authenticator app**. The plugin needs the authenticator *secret*, not a one-time code (see [Configuration](#configuration)).

Python dependencies ([smartrent-py](https://github.com/ZacheryThomas/smartrent.py), [aiohttp](https://docs.aiohttp.org/), [pyotp](https://pyauth.github.io/pyotp/) and [more-itertools](https://more-itertools.readthedocs.io/)) are listed in the plugin's `requirements.txt` and are installed by Indigo automatically when the plugin is enabled.

## Installation

1. Download `SmartRent.indigoPlugin.zip` from the latest [release](https://github.com/AaronLionsheep/SmartRent/releases).
2. Unzip it and double-click `SmartRent.indigoPlugin`. Indigo will install and enable the plugin.
3. Configure the plugin as described below.

## Configuration

Open **Plugins → SmartRent → Configure…** and fill in:

| Field | Description |
|---|---|
| Email | The email address you use to sign in to SmartRent. |
| Password | Your SmartRent password. |
| 2FA Secret | The secret key from your SmartRent authenticator-app setup (see below). This is **not** the 6-digit code. |
| Log level | Debug, Info (default), or Warning. |

### Finding your 2FA secret

When you set up an authenticator app for SmartRent, you're shown a QR code. Most setup screens also offer a text version of the key (often labeled something like "can't scan the code?"). That text, usually a long string of letters and numbers, is the secret the plugin needs.

If 2FA is already set up and you no longer have the secret, you'll typically need to turn 2FA off and back on in SmartRent to get a new one. Add the new secret to your authenticator app *and* to the plugin.

Use the **Check 2FA code** button to confirm the secret is correct: the code it shows should match the one in your authenticator app.

Some setup screens show the secret in groups separated by spaces (for example, `ABCD EFGH IJKL MNOP`). You can enter it as shown: spaces, dashes, and lowercase letters are fine and are cleaned up when you save.

> **Note:** The plugin logs in to SmartRent when it starts. If you change your email, password, or 2FA secret, reload the plugin (**Plugins → SmartRent → Reload**) for the change to take effect.

## Adding devices

1. In Indigo, create a new device and choose **SmartRent** as the type.
2. Pick the model: **Door Lock**, **Thermostat**, or **Leak Sensor**.
3. Select the matching device from the **SmartRent Device** menu, which lists the devices on your SmartRent account of that kind.
4. Save. The device will populate with its current state and then update live.

> **Note:** The plugin loads your SmartRent device list when it starts. If you add a device to your SmartRent account later, reload the plugin (**Plugins → SmartRent → Reload**) before it will appear in the **SmartRent Device** menu.

### Door Lock

Door locks are Indigo relay devices with the lock subtype, so Indigo shows them with lock and unlock controls. Use the **Lock** and **Unlock** actions to control them.

| State | Description |
|---|---|
| `lockStatus` | `locked` or `unlocked` (shown in the device list). |
| `onOffState` | `true` when locked. |
| `batteryLevel` | Battery percentage reported by the lock. |
| `online` | Whether SmartRent reports the lock as online. |
| `lastNotification` | The most recent notification SmartRent reported for the lock, as SmartRent sends it (for example `ALARM_TYPE_19_LEVEL_3`). Shown in Indigo as its description. Empty until the lock reports one. |
| `lastNotificationDescription` | A plain-language description of `lastNotification`, such as `Unlocked at keypad (user 3)`. Notifications the plugin doesn't recognize are shown unchanged. |
| `jammed` | `true` after the lock reports a jam, until it next locks or unlocks successfully. |

SmartRent reports lock events as Z-Wave alarm codes in the form `ALARM_TYPE_<type>_LEVEL_<level>`. The plugin describes the codes below, which come from Yale's Z-Wave documentation. Other brands mostly use the same codes, but some differ.

| Type | Event | Level |
|---|---|---|
| 9 | Deadbolt jammed | 1 = while locking, 2 = while unlocking |
| 17 | Keypad lock jammed | |
| 18 | Locked at keypad | User code slot (0 = master code) |
| 19 | Unlocked at keypad | User code slot (0 = master code) |
| 21 | Locked manually | 1 = key or thumb turn, 2 = touch to lock, 3 = inside button |
| 22 | Unlocked manually | 1 = key or thumb turn, 2 = inside button |
| 24 | Locked remotely (app, Indigo) | |
| 25 | Unlocked remotely (app, Indigo) | |
| 27 | Auto re-locked | |
| 33 | User code deleted | User code slot (0 = all codes) |
| 112 | User code added or changed | User code slot (0 = programming code) |
| 113 | Duplicate user code | User code slot |
| 130 | Lock clock needs to be set | |
| 131 | Disabled user code entered | User code slot |
| 132 | User code entered outside its schedule | User code slot |
| 160 | Invalid code entered | Attempt number |
| 161 | Tamper alarm | 1 = too many keypad attempts, 2 = front cover removed |
| 167 | Low battery | Battery % |
| 168 | Critical battery | Battery % |

To see what your lock sends, set the plugin's log level to **Debug** and operate the lock: each new notification is logged with its description.

To trigger on lock events, create a trigger with the **SmartRent → Lock Event** type. It fires every time the lock reports a notification, and you can narrow it down with these options:

- **Lock**: a specific lock, or **Any lock**.
- **Event**: **Any event** or one of the events in the table above, such as **Unlocked at keypad** or **Deadbolt jammed**.
- **User code slot**: for events that report a user code slot (such as **Unlocked at keypad**), only fire for that slot. Leave it blank for any slot, and use `0` for the master code.

For example, a **Lock Event** trigger for **Unlocked at keypad**, user code slot `3` on your front door fires only when that code unlocks that door.

Lock Event triggers only fire for notifications the lock reports while the plugin is running. They don't fire from the notification stored from before, when the plugin or a device starts.

A **Device State Changed** trigger on `lastNotification` also works, but keep these limits in mind, which **Lock Event** triggers don't have:

- **The notification arrives after the lock state.** SmartRent sends them as separate updates, so `lockStatus` changes first and `lastNotification` a moment later. An action triggered by `lockStatus` that reads `lastNotification` will see the previous event.
- **Repeated notifications don't fire a trigger.** If the lock sends the same notification twice in a row (for example, two manual unlocks with nothing in between), the state's value doesn't change, so a **Device State Changed** trigger fires only the first time.

### Thermostat

Thermostats are native Indigo thermostat devices and support the built-in thermostat actions.

| Indigo | SmartRent |
|---|---|
| HVAC mode Heat / Cool / Heat-Cool (Auto) / Off | `heat` / `cool` / `auto` / `off` |
| HVAC mode Heat (incoming only) | `aux_heat` |
| Fan mode Auto / Always On | `auto` / `on` |
| Heat and cool setpoints | Heating and cooling setpoints |

The device also reports current temperature, humidity, whether heating or cooling is running, and an `online` state.

SmartRent's `aux_heat` mode (for example, a heat pump in emergency heat) shows as Heat in Indigo. To tell it apart from normal heat, use the `hvacMode` state, which holds SmartRent's raw HVAC mode (`heat`, `aux_heat`, ...). The `fanMode` state likewise holds SmartRent's raw fan mode. If SmartRent reports a mode Indigo has no equivalent for, the Indigo mode is left unchanged and a warning is logged once, until the value changes.

### Leak Sensor

Leak sensors are Indigo sensor devices. They show **Leak** or **Dry** in the device list, with the tripped sensor icon while a leak is detected. Until SmartRent reports a state for the sensor, it shows **Unknown** with no state icon instead of Dry, and its last `onOffState` value is kept.

| State | Description |
|---|---|
| `onOffState` | `true` when a leak is detected (shown as Leak / Dry, or Unknown until a state is reported). |
| `batteryLevel` | Battery percentage reported by the sensor. |
| `online` | Whether SmartRent reports the sensor as online. |

## Using SmartRent devices in Indigo

Because these are standard Indigo devices, you can use them anywhere you'd use a built-in lock, thermostat or sensor. A few ideas:

- Trigger an Action Group when the front door is unlocked.
- Lock the door on a schedule each night.
- Run an Action Group when a lock's `lastNotification` changes, for example when the door is unlocked from the keypad.
- Get a notification when a lock's `jammed` state becomes true.
- Switch the thermostat to a setback temperature when everyone leaves.
- Send a notification when a leak sensor detects water.
- Get a notification when a device's `online` state becomes false, or when a lock's or leak sensor's battery runs low.

From a Python script in Indigo, the standard device commands work too:

```python
lock = indigo.devices["Front Door"]
indigo.device.lock(lock)

thermostat = indigo.devices["Living Room Thermostat"]
indigo.thermostat.setHeatSetpoint(thermostat, value=68)
```

See the Indigo [scripting tutorial](https://www.indigodomo.com/docs/plugin_scripting_tutorial) for more.

## Troubleshooting

- **"The email, password, and 2FA secrets are not configured!"**: open the plugin configuration and fill in all three fields, then reload the plugin.
- **"SmartRent rejected the login. Check your email, password, and 2FA secret."**: SmartRent didn't accept your credentials. Check your email and password, use **Check 2FA code** to confirm the code matches your authenticator app, then reload the plugin.
- **"Couldn't reach SmartRent: ..."**: the plugin couldn't connect to SmartRent, or SmartRent returned an unexpected response. Check your network connection, wait a few minutes in case SmartRent is having problems, then reload the plugin.
- **"Timed out connecting to SmartRent."**: SmartRent didn't respond in time. This is usually temporary; reload the plugin to try again.
- **"Invalid 2FA secret: ..."**: shown when you click **Check 2FA code** or save the plugin configuration with a secret that isn't valid. Check that the secret was copied completely, and that you used the secret rather than a 6-digit code. See [Finding your 2FA secret](#finding-your-2fa-secret).
- **The SmartRent Device menu says "No connection to SmartRent API"**: the plugin couldn't log in. Look in the Event Log for one of the login errors above, fix the cause, then reload the plugin.
- **"Can't reach '...': not connected to SmartRent."**: the plugin isn't logged in to SmartRent, so it can't control the device. Look in the Event Log for one of the login errors above, fix the cause, then reload the plugin.
- **"No SmartRent device linked to ..."**: edit the Indigo device and choose a device from the **SmartRent Device** menu.
- **A device is missing from the SmartRent Device menu**: the device list is loaded when the plugin starts, so devices added to your SmartRent account afterward won't appear until you reload the plugin. Also check that you picked the right model: the menu only lists SmartRent devices of the selected kind (Door Lock, Thermostat, or Leak Sensor).
- **Something else**: set the log level to **Debug**, reproduce the problem, and include the relevant Indigo Event Log lines when asking for help.

For help, post in the plugin's [Indigo forum](https://forums.indigodomo.com/viewforum.php?f=330) or open an [issue](https://github.com/AaronLionsheep/SmartRent/issues).

## Development and contributing

See [DEVELOPMENT.md](DEVELOPMENT.md) for how the plugin is structured and how to set up a local environment, and [CONTRIBUTING.md](CONTRIBUTING.md) for how to report issues and submit pull requests.
