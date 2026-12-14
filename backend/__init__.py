"""MyProxy — an intercepting proxy for authorized web security testing."""
#  release-hygiene: single source of truth for the version. pyproject.toml
# reads this via setuptools' dynamic attr and the FastAPI app imports it —
# three places used to drift independently (2.0.0 / 4.0.0 / 4.0.0).
__version__ = "1.0.0"
