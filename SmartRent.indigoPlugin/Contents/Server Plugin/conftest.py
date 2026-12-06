from concurrent.futures import Future, wait

import pytest
from plugin import Plugin
from pytest_indigo import IndigoMock


@pytest.fixture(scope="session")
def _stopped_plugins():
    """Plugins whose asyncio threads were told to stop, joined once at the end of the session."""
    plugins: list[Plugin] = []
    yield plugins

    # Each thread checks stopThread every second, so joining them together costs about a second in total
    for plugin in plugins:
        plugin._async_thread.join(timeout=5)
        plugin.loop.close()


@pytest.fixture()
def plugin(plugin, _stopped_plugins) -> Plugin:
    # Plugin.__init__ starts a non-daemon asyncio thread that runs until stopThread is set, which would hang pytest
    yield plugin
    plugin.stopThread = True
    _stopped_plugins.append(plugin)


@pytest.fixture()
def indigo(indigo) -> IndigoMock[Plugin]:
    return indigo


@pytest.fixture()
def submitted(plugin, monkeypatch) -> list[Future]:
    """
    Futures of the coroutines the plugin submits with `run`. Call `wait(submitted)` before checking what they did.
    """
    futures: list[Future] = []
    run = plugin.run

    def record(coro, description=None):
        future = run(coro, description)
        futures.append(future)
        return future

    monkeypatch.setattr(plugin, "run", record)
    yield futures

    # Don't leave coroutines running on the loop after the test
    wait(futures, timeout=5)
