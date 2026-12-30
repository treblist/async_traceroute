# async_traceroute

A from-scratch `traceroute` built for low latency.

`async_traceroute` fires all 30 probes at once (one probe per hop, TTL 1..30),
collects replies in a single receive loop, retries each failed probe exactly
once, and reports one RTT per hop. It stops at the hop where the destination
answers.

The system `traceroute` fires sequentially; this version fires all probes in
one burst, so it cuts the wall time.

## How to run

```bash
git clone <repo>
cd async_traceroute
g++ -o traceroute traceroute.cpp
sudo ./traceroute <hostname|ip>
```

![traceroute output](run_traceroute.png)

Raw sockets require root (`CAP_NET_RAW`).

## Benchmark

```bash
sudo ./bench.sh 1.1.1.1
```

Output:

```
=== dependency checks ===
g++: /usr/bin/g++
system traceroute: /usr/bin/traceroute
sudo access: yes (raw sockets allowed)

=== compile with g++ ===
compiled traceroute

=== benchmark: 1.1.1.1 ===
----------------------------------------
mine   | wall time: 2017 ms
system | wall time: 9864 ms
----------------------------------------
```

![bench.sh output](bench.sh_run.png)

## Limitations

- not as robust as the system traceroute
- if routers is more than 30, won't capture all
- it's not efficient; lots of unused icmp packets sent, if routers is less than 30

note: this readme is tailored for linux users
