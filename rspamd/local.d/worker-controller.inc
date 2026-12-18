bind_socket = "0.0.0.0:11334";
# Only connections from inside the rspamd container itself skip the password.
# Anything arriving over the Docker network (including host-published ports,
# which show up from the Docker gateway in 172.16.0.0/12) must authenticate.
# Passwords live in the git-ignored rspamd/override.d/worker-controller.inc.
secure_ip = "127.0.0.1, ::1";
