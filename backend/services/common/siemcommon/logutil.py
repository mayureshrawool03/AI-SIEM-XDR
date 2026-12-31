import json
import logging
import sys
import time

from .redact import redact_text


class JsonFormatter(logging.Formatter):
    def format(self, record):
        msg = redact_text(record.getMessage())[0]
        d = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + "Z",
             "level": record.levelname, "svc": record.name, "msg": msg}
        if record.exc_info:
            d["exc"] = redact_text(self.formatException(record.exc_info))[0]
        return json.dumps(d)


def get_logger(name):
    lg = logging.getLogger(name)
    if not lg.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(JsonFormatter())
        lg.addHandler(h)
        lg.setLevel(logging.INFO)
        lg.propagate = False
    return lg
