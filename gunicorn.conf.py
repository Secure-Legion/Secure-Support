import os
import sys
import logging

import lib.settings as settings


STAGE = settings.load_conf()['env']['stage']


# removes all production logging
accesslog = None
errorlog = os.devnull
loglevel = "critical"
capture_output = True
syslog = False
disable_redirect_access_to_syslog = True


if STAGE == "dev":
    raise EnvironmentError("Cannot start production script in dev environment")
else:
    logging.disable(sys.maxsize)
