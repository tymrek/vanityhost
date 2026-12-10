#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""lab-secrets.py: lab-only secrets inside the lab VM, created if absent, never printed.

Run by lab/lab-secrets.sh (as root in the VM, via `vbox-lab.sh run python3 -I -c ...`).
usage: lab-secrets.py ZNC_CONFIG_FILE ZNC_PORT

  ZNC_CONFIG_FILE  a znc.conf with one user `lab` and a random password, the listener on
                   ZNC_PORT with SSL (production's is the operator's own znc.conf)
"""
import hashlib, os, secrets, sys
path, port = sys.argv[1], sys.argv[2]
if not os.path.exists(path):
    salt, pw = secrets.token_hex(10), secrets.token_urlsafe(16)
    h = hashlib.sha256((pw + salt).encode()).hexdigest()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, f"""// lab-only znc.conf (lab/test-07-roles.sh)
Version = 1.9.1
<Listener listener0>
	AllowIRC = true
	AllowWeb = false
	IPv4 = true
	IPv6 = false
	Port = {port}
	SSL = true
</Listener>
<User lab>
	Admin = true
	Nick = lab
	<Pass password>
	\tMethod = SHA256
	\tHash = {h}
	\tSalt = {salt}
	</Pass>
</User>
""".encode())
    os.close(fd)
