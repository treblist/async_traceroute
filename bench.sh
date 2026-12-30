#!/usr/bin/env bash
set -u

if [ -z "$1" ]; then
    echo "usage: $0 <hostname|ip>"
    echo "example: $0 google.com"
    exit 1
fi

HOST="$1"

echo "=== dependency checks ==="

if ! command -v g++ > /dev/null 2>&1; then
    echo "g++ not found"
    exit 1
fi
echo "g++: $(command -v g++)"

if ! command -v traceroute > /dev/null 2>&1; then
    echo "system traceroute not found (install inetutils-traceroute or iputils-traceroute)"
    exit 1
fi
echo "system traceroute: $(command -v traceroute)"

if command -v sudo > /dev/null 2>&1 && sudo -n true 2>/dev/null; then
    echo "sudo access: yes (raw sockets allowed)"
else
    echo "sudo access: no (our traceroute needs root for raw sockets)"
fi

echo ""
echo "=== compile with g++ ==="
if ! g++ -O2 -std=c++17 -Wall -Wextra -pthread -o traceroute traceroute.cpp; then
    echo "compile failed"
    exit 1
fi
echo "compiled traceroute"

echo ""
echo "=== benchmark: $HOST ==="
echo "----------------------------------------"

start=$(date +%s%N)
./traceroute "$HOST" > /dev/null 2>&1
rc=$?
end=$(date +%s%N)
ms=$(( (end - start) / 1000000 ))
if [ "$rc" -ne 0 ]; then
    echo "mine   | wall time: ${ms} ms (run failed — need root?)"
else
    echo "mine   | wall time: ${ms} ms"
fi

start=$(date +%s%N)
traceroute "$HOST" > /dev/null 2>&1
rc=$?
end=$(date +%s%N)
ms=$(( (end - start) / 1000000 ))
if [ "$rc" -ne 0 ]; then
    echo "system | wall time: ${ms} ms (run failed — need root?)"
else
    echo "system | wall time: ${ms} ms"
fi

echo "----------------------------------------"
