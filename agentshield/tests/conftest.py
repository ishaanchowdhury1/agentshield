import os

import pytest
from dotenv import load_dotenv


def pytest_addoption(parser):
    parser.addoption(
        "--run-live",
        action="store_true",
        default=False,
        help="Run tests marked as live (call the real Groq API).",
    )


def pytest_collection_modifyitems(config, items):
    run_live = config.getoption("--run-live")
    if run_live:
        load_dotenv()

    has_key = bool(os.getenv("GROQ_API_KEY"))

    skip_no_flag = pytest.mark.skip(reason="need --run-live option to run")
    skip_no_key = pytest.mark.skip(reason="GROQ_API_KEY is not configured")

    for item in items:
        if "live" not in item.keywords:
            continue
        if not run_live:
            item.add_marker(skip_no_flag)
        elif not has_key:
            item.add_marker(skip_no_key)
