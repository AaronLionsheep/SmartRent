# Contributing

Thanks for your interest in improving the SmartRent Indigo plugin! For help setting up a local environment and understanding how the plugin is built, see [DEVELOPMENT.md](DEVELOPMENT.md).

## Reporting issues

Bugs and feature requests are tracked in [GitHub Issues](https://github.com/AaronLionsheep/SmartRent/issues). When reporting a bug, set the plugin's log level to **Debug**, reproduce the problem, and include the relevant Indigo Event Log lines along with your Indigo and plugin versions.

## Pull requests

Pull request titles must follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) (for example, `feat: add leak sensor support` or `fix: handle offline locks`). This is checked automatically, and the PR title is used to build the changelog.

Every pull request is also checked with [Ruff](https://docs.astral.sh/ruff/) for lint errors, import order, and formatting. Run `ruff check --fix .` and `ruff format .` before pushing; see [Linting and formatting](DEVELOPMENT.md#linting-and-formatting) for details.

Pull requests that change the plugin's dependencies also check that `requirements.txt` was regenerated from `requirements.in`, and that every package installs from a pre-built wheel and imports on Apple Silicon and Intel Macs. New dependencies must provide wheels for both. See [Dependencies](DEVELOPMENT.md#dependencies) for how to add or update one.

Every pull request also runs the unit tests. Add or update tests for the behavior you change, and run `pytest` before pushing; see [Testing](DEVELOPMENT.md#testing) for details. The tests use a mocked Indigo server, so please also test your change in Indigo and describe what you tested in the pull request.

## Releases

Releases are managed with [release-please](https://github.com/googleapis/release-please): merging to `main` updates a release PR that bumps the version in `Info.plist` and updates [CHANGELOG.md](CHANGELOG.md). Publishing a release attaches a zipped `SmartRent.indigoPlugin` automatically. Dependencies are kept up to date by [Renovate](https://docs.renovatebot.com/).
