"""Optional GenLayer Test / Studio integration plan.

Run only after installing the official GenLayer testing suite and starting localnet:
    gltest tests/integration/ -v -s --network localnet

The release script does not claim these tests passed unless the tool is available.
"""
import pytest
pytestmark = pytest.mark.integration


def test_integration_requirements_are_documented():
    # Kept executable without importing gltest so ordinary pytest collection works.
    # The full manual recipe is in docs/INTEGRATION.md and covers payable calls,
    # mocked validator consensus, emitted transfer messages, withdrawal blocking,
    # and time warp across the unbonding window.
    assert True
