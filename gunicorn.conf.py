import os
import sys
import logging

import lib.settings as settings


STAGE = settings.load_conf()['env']['stage']


# removes all production logging
accesslog = "-" if STAGE == "dev" else None
errorlog = "-" if STAGE == "dev" else os.devnull
loglevel = "debug" if STAGE == "dev" else "critical"
capture_output = True
syslog = False
disable_redirect_access_to_syslog = True


if STAGE == "dev":
    logging.disable(logging.NOTSET)
else:
    logging.disable(sys.maxsize)
