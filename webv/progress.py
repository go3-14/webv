"""A single self-updating status line on stderr (interactive terminals only).

Log records are printed above the line: the line is cleared before a record
is emitted and redrawn afterwards, so normal logging keeps working.
"""

from __future__ import annotations

import logging
import sys
import threading
import time


class Progress:
    def __init__(self, enabled: bool, stream=None):
        self.stream = stream or sys.stderr
        self.enabled = enabled and hasattr(self.stream, "isatty") and self.stream.isatty()
        self._lock = threading.RLock()
        self._text = ""
        self._last_draw = 0.0
        self._patched: list[tuple[logging.Handler, object]] = []

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> Progress:
        if self.enabled:
            for handler in logging.getLogger().handlers:
                if isinstance(handler, logging.StreamHandler) and handler.stream in (sys.stderr, self.stream):
                    original = handler.emit
                    self._patched.append((handler, original))
                    handler.emit = self._wrap_emit(original)
        return self

    def __exit__(self, *exc) -> None:
        self.clear()
        for handler, original in self._patched:
            handler.emit = original
        self._patched.clear()

    def _wrap_emit(self, original):
        def emit(record):
            with self._lock:
                self._erase()
                original(record)
                self._draw(force=True)
        return emit

    # -- drawing ---------------------------------------------------------
    def _erase(self) -> None:
        if self.enabled and self._text:
            self.stream.write("\r\033[K")

    def _draw(self, force: bool = False) -> None:
        if not self.enabled or not self._text:
            return
        now = time.monotonic()
        if not force and now - self._last_draw < 0.1:
            return
        self._last_draw = now
        self.stream.write("\r\033[K" + self._text[:200])
        self.stream.flush()

    def update(self, text: str) -> None:
        if not self.enabled:
            return
        with self._lock:
            self._text = text
            self._draw()

    def clear(self) -> None:
        with self._lock:
            self._erase()
            self._text = ""
            if self.enabled:
                self.stream.flush()


class NullProgress(Progress):
    def __init__(self):
        super().__init__(enabled=False)
