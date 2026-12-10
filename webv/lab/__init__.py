"""`webv lab`: a deliberately vulnerable practice app, local only."""

from .app import CHALLENGES, Challenge, make_lab_server, serve_lab

__all__ = ["CHALLENGES", "Challenge", "make_lab_server", "serve_lab"]
