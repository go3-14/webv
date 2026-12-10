import io
import logging

from webv.progress import Progress


class TTY(io.StringIO):
    def isatty(self):
        return True


def test_progress_disabled_on_non_tty():
    stream = io.StringIO()
    with Progress(enabled=True, stream=stream) as p:
        p.update("hello")
    assert stream.getvalue() == ""


def test_progress_line_is_cleared_around_log_records():
    stream = TTY()
    handler = logging.StreamHandler(stream)
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        with Progress(enabled=True, stream=stream) as p:
            p.update("Fuzzing 1/2")
            logging.getLogger().warning("a log line")
        out = stream.getvalue()
        assert "Fuzzing 1/2" in out and "a log line" in out
        assert out.endswith("\r\x1b[K")  # line cleared on exit
        assert handler.emit.__name__ == "emit" and not hasattr(handler.emit, "__wrapped__")
    finally:
        root.removeHandler(handler)
