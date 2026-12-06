# Development

This guide covers how the SmartRent Indigo plugin is structured and how to set up a local environment. If you'd like to contribute changes, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Project layout

The plugin source lives in `SmartRent.indigoPlugin/Contents/Server Plugin/`:

| File | Purpose |
|---|---|
| `plugin.py` | Plugin logic: SmartRent login, device sync, and Indigo action handlers. |
| `lock_notifications.py` | Decoding of door lock notifications (Z-Wave alarm codes) into descriptions and the jammed state. It doesn't import `indigo`, so it can be run and tested outside Indigo. |
| `Devices.xml` | Door Lock, Thermostat, and Leak Sensor device definitions. |
| `PluginConfig.xml` | Plugin configuration dialog. |
| `requirements.in` | The Python packages the plugin imports directly. |
| `requirements.txt` | Lockfile generated from `requirements.in`. Indigo installs the plugin's dependencies from it. |

See the [Indigo Plugin Developer's Guide](https://www.indigodomo.com/docs/plugin_guide) for how these files fit together.

SmartRent communication uses [smartrent-py](https://github.com/ZacheryThomas/smartrent.py), which is built on `asyncio`. Indigo plugins run synchronously, so the plugin runs its own event loop on a background thread and submits work to it with [`asyncio.run_coroutine_threadsafe`](https://docs.python.org/3/library/asyncio-task.html#asyncio.run_coroutine_threadsafe).

## Local environment

A [conda](https://docs.conda.io/) environment with Python 3.13, [Ruff](https://docs.astral.sh/ruff/), [pytest](https://docs.pytest.org/), [uv](https://docs.astral.sh/uv/) and the [GitHub CLI](https://cli.github.com/) is defined in `environment.yaml`:

```sh
conda env create -f environment.yaml
conda activate indigo-smartrent-dev
```

If `environment.yaml` or `requirements.txt` changes, update the environment with `conda env update -f environment.yaml --prune`.

The `indigo` module is only available inside Indigo, so the plugin itself must be run and tested there.

## Dependencies

The plugin's dependencies are kept in two files in `SmartRent.indigoPlugin/Contents/Server Plugin/`:

- `requirements.in` lists the packages the plugin imports directly, with only the version limits it needs. Indigo installs these on users' machines, so only add packages the plugin needs when it runs. Dev-only tools go in `environment.yaml` instead.
- `requirements.txt` is a lockfile generated from `requirements.in` with `uv pip compile --universal`. It pins every package, including indirect ones, for both Apple Silicon and Intel Macs on Python 3.11 and newer.

Don't edit `requirements.txt` by hand. After changing `requirements.in`, regenerate it from the repository root with [scripts/compile-requirements.sh](scripts/compile-requirements.sh). Extra arguments are passed to `uv pip compile`, for example `--upgrade-package aiohttp`:

```sh
scripts/compile-requirements.sh
```

Keep the generated header: Renovate reads the `uv pip compile` command from it to regenerate the lockfile, so the script must keep calling uv directly. Renovate opens a pull request for each new release of a package in `requirements.in` that only updates the lockfile, and a regular lockfile maintenance pull request that updates the indirect packages.

The [Dependencies workflow](.github/workflows/dependencies.yml) runs on pull requests that change these files, weekly, and on demand. It checks that `requirements.txt` matches `requirements.in`, and that the dependencies install from pre-built wheels and import on Apple Silicon and Intel macOS with Python 3.11 and 3.13.

## Linting and formatting

The project uses [Ruff](https://docs.astral.sh/ruff/) for linting, import sorting, and formatting. Its settings are in [`ruff.toml`](ruff.toml): a 120-character line length, Python 3.11 as the target version, and the Pyflakes (`F`), pycodestyle error (`E4`, `E7`, `E9`), and isort (`I`) rules.

Before opening a pull request, run these from the repository root:

```sh
ruff check --fix .   # lint, and fix what can be fixed automatically (including import order)
ruff format .        # format the code
```

The [Lint workflow](.github/workflows/lint.yml) runs the same checks on every pull request, using the Ruff version pinned in that file. [Renovate](https://docs.renovatebot.com/) keeps that version up to date. `environment.yaml` installs the latest Ruff, so if your local results differ from CI, install the pinned version (for example, `pip install ruff==0.17.3`).

### VS Code

The repository's [VS Code settings](.vscode/settings.json) format files and organize imports with Ruff on save. Install the [Ruff extension](https://marketplace.visualstudio.com/items?itemName=charliermarsh.ruff) to use them. The extension reads `ruff.toml`, so it uses the same rules as CI. It bundles its own Ruff version, though, so if it ever disagrees with CI, set the extension's [`ruff.path`](https://docs.astral.sh/ruff/editors/settings/#path) to a Ruff installed at the pinned version.
