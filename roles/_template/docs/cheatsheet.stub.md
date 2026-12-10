### @@{role}

| Command | What |
|---|---|
| `incus exec @@{role} -- systemctl status @@{role}` | the service |
| `incus exec logmon -- tail /var/log/remote/@@{role}/@@{role}.log` | its log on logmon |
