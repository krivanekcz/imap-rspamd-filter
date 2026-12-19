local_addrs = "127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";
dns {
  nameserver = ["unbound:53"];
}
# Pick up dashboard edits to the sender lists quickly.
map_watch_interval = 30s;
