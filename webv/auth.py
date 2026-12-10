"""Load an auth.json file into an AuthConfig, and a standalone login check.

Example auth.json (static credential):
    {"cookie": "session=abc123"}      or      {"bearer": "eyJ..."}

Example auth.json (JSON API login returning a token, e.g. OWASP Juice Shop):
    {
        "login_url": "http://localhost:3000/rest/user/login",
        "login_format": "json",
        "username_field": "email",
        "password_field": "password",
        "username": "test@example.com",
        "password": "test1234",
        "token_path": "authentication.token"
    }

See config.AuthConfig for every option.
"""

import json
import logging

from .config import AuthConfig
from .http_client import WebvClient


def load_auth(path: str) -> AuthConfig:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return AuthConfig.from_dict(data)


def login_test(path: str, url: str) -> bool:
    """Standalone `webv login-test` command: verify auth.json actually works
    before running a full scan against `url`."""
    try:
        auth = load_auth(path)
    except (OSError, ValueError) as e:
        logging.error("Could not load auth file %s: %s", path, e)
        return False
    client = WebvClient(auth=auth)
    try:
        if not client.authenticated:
            logging.error("Authentication failed — see the warning above for details.")
            return False
        res, _ = client.get(url)
        if res is None:
            logging.error("Could not reach %s after authenticating.", url)
            return False
        logging.info("Authenticated session reached %s (HTTP %s).", url, res.status_code)
        return True
    finally:
        client.close()
