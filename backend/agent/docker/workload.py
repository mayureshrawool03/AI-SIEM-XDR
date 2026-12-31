# Works on Python 2.7 and 3. Generates demo log lines and file modifications for the demo agent containers.
from __future__ import print_function
import os, random, socket, time

LOG = "/data/demo/logs/auth.log"
CONF = "/data/demo/fim/app.conf"
host = socket.gethostname()
n = 0
while True:
    n += 1
    ts = time.strftime("%b %e %H:%M:%S")
    lines = []
    if n % 3 == 0:
        src = "198.51.100.%d" % random.randint(30, 200)
        for _ in range(random.randint(5, 9)):
            lines.append("%s %s sshd[%d]: Failed password for root from %s port %d ssh2" % (ts, host, random.randint(1000, 9999), src, random.randint(30000, 60000)))
    lines.append("%s %s sudo:    ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/apt list" % (ts, host))
    with open(LOG, "a") as f:
        f.write("\n".join(lines) + "\n")
    if n % 4 == 0:
        with open(CONF, "w") as f:
            f.write("setting=%d\n" % random.randint(1, 10 ** 6))
    time.sleep(8)
