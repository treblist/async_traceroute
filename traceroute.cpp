#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

using Clock = std::chrono::steady_clock;

static const std::chrono::milliseconds GLOBAL_TIMEOUT(1000);
static const int DEFAULT_MAX_HOPS = 30;

struct ProbeInfo
{
    bool replied = false;
    double rtt_ms = 0.0;
    std::string from;
    Clock::time_point sent_at{};
};

static u_int16_t calculate_checksum(const void* data, size_t length)
{
    u_int32_t sum = 0;
    const u_int16_t* ptr = static_cast<const u_int16_t*>(data);

    while (length > 1)
    {
        sum += *ptr++;
        length -= 2;
    }
    if (length > 0)
    {
        sum += *reinterpret_cast<const u_int8_t*>(ptr);
    }
    while (sum >> 16)
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<u_int16_t>(~sum);
}

// Send one ICMP probe with the given TTL. seq identifies the probe.
// The kernel builds the IP header (IP_HDRINCL is not set); only the TTL
// has to be requested via the IP_TTL socket option.
static bool send_probe(int fd, const sockaddr_in& dest, int ttl,
                       u_int16_t ident, int seq, Clock::time_point& sent_at)
{
    if (ttl < 1 || ttl > 255)
    {
        return false;
    }
    int ttl_opt = ttl;
    if (setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl_opt, sizeof(ttl_opt)) != 0)
    {
        return false;
    }

    char packet[sizeof(icmphdr) + sizeof(Clock::time_point)] = {};
    icmphdr* icmp = reinterpret_cast<icmphdr*>(packet);
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->un.echo.id = htons(ident);
    icmp->un.echo.sequence = htons(static_cast<u_int16_t>(seq));
    sent_at = Clock::now();
    std::memcpy(packet + sizeof(icmphdr), &sent_at, sizeof(sent_at));
    icmp->checksum = calculate_checksum(packet, sizeof(packet));

    ssize_t n = sendto(fd, packet, sizeof(packet), 0,
                       reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    return n == static_cast<ssize_t>(sizeof(packet));
}

// Record a reply for the probe with the matching sequence number.
// A time exceeded identifies its probe via the sequence number of the
// echo request embedded in the message.
static void process_packet(const char* buf, ssize_t n, const sockaddr_in& from,
                            u_int16_t ident, std::vector<ProbeInfo>& probes,
                            int max_hops)
{
    if (n < static_cast<ssize_t>(sizeof(iphdr)))
    {
        return;
    }
    const iphdr* ip = reinterpret_cast<const iphdr*>(buf);
    if (ip->version != 4)
    {
        return;
    }
    size_t ip_len = ip->ihl * 4;
    if (ip_len < sizeof(iphdr) || static_cast<size_t>(n) < ip_len + sizeof(icmphdr))
    {
        return;
    }
    const icmphdr* icmp =
        reinterpret_cast<const icmphdr*>(reinterpret_cast<const u_int8_t*>(buf) + ip_len);

    int seq = -1;
    if (icmp->type == ICMP_ECHOREPLY)
    {
        if (ntohs(icmp->un.echo.id) != ident)
        {
            return;
        }
        seq = ntohs(icmp->un.echo.sequence);
    }
    else if (icmp->type == ICMP_TIME_EXCEEDED)
    {
        // The message wraps the original IP header + ICMP echo request.
        const u_int8_t* inner = reinterpret_cast<const u_int8_t*>(buf) + ip_len + sizeof(icmphdr);
        if (static_cast<size_t>(n) <
            ip_len + sizeof(icmphdr) + sizeof(iphdr) + sizeof(icmphdr))
        {
            return;
        }
        const iphdr* orig_ip = reinterpret_cast<const iphdr*>(inner);
        if (orig_ip->protocol != IPPROTO_ICMP)
        {
            return;
        }
        size_t orig_ip_len = orig_ip->ihl * 4;
        if (orig_ip_len < sizeof(iphdr) ||
            static_cast<size_t>(n) < ip_len + sizeof(icmphdr) + orig_ip_len + sizeof(icmphdr))
        {
            return;
        }
        const icmphdr* orig_icmp =
            reinterpret_cast<const icmphdr*>(reinterpret_cast<const u_int8_t*>(inner) + orig_ip_len);
        if (ntohs(orig_icmp->un.echo.id) != ident)
        {
            return;
        }
        seq = ntohs(orig_icmp->un.echo.sequence);
    }
    else
    {
        return;
    }

    if (seq < 1 || seq > max_hops)
    {
        return;
    }

    ProbeInfo& p = probes[seq];
    if (p.replied)
    {
        return;
    }
    p.replied = true;
    p.rtt_ms =
        std::chrono::duration<double, std::milli>(Clock::now() - p.sent_at).count();

    char from_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, from_ip, sizeof(from_ip));
    p.from = from_ip;
}

static bool all_replied(const std::vector<ProbeInfo>& probes, int max_hops)
{
    for (int i = 1; i <= max_hops; ++i)
    {
        if (!probes[i].replied)
        {
            return false;
        }
    }
    return true;
}

// Collect replies until every probe has replied or the deadline passes.
static void collect(int fd, std::vector<ProbeInfo>& probes, int max_hops,
                    u_int16_t ident, Clock::time_point deadline)
{
    while (!all_replied(probes, max_hops) && Clock::now() < deadline)
    {
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, 10);
        if (pr <= 0)
        {
            continue;
        }

        char buf[2048];
        sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&from), &fromlen);
        if (n <= 0)
        {
            continue;
        }
        process_packet(buf, n, from, ident, probes, max_hops);
    }
}

int main(int argc, char* argv[])
{
    if (argc < 2)
    {
        std::cerr << "usage: " << argv[0] << " <hostname|ip> [hops]\n";
        return 1;
    }

    int max_hops = DEFAULT_MAX_HOPS;
    if (argc >= 3)
    {
        max_hops = std::atoi(argv[2]);
        if (max_hops < 1 || max_hops > 255)
        {
            std::cerr << "invalid hop count: " << argv[2] << "\n";
            return 1;
        }
    }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_RAW;
    hints.ai_protocol = IPPROTO_ICMP;

    struct addrinfo* ai = nullptr;
    if (getaddrinfo(argv[1], nullptr, &hints, &ai) != 0 || ai == nullptr)
    {
        std::cerr << "cannot resolve \"" << argv[1] << "\"\n";
        return 1;
    }
    sockaddr_in dest;
    std::memcpy(&dest, ai->ai_addr, sizeof(dest));
    char dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &dest.sin_addr, dest_ip, sizeof(dest_ip));
    freeaddrinfo(ai);

    // Single raw socket for sending and receiving
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0)
    {
        std::cerr << "socket: " << std::strerror(errno)
                  << " (raw sockets need root: run with sudo)\n";
        return 1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    const u_int16_t ident = static_cast<u_int16_t>(getpid() & 0xffff);

    std::vector<ProbeInfo> probes(max_hops + 1);

    std::cout << "traceroute to " << argv[1] << " (" << dest_ip
              << "), " << max_hops << " hops max, async fire-all\n";
    std::cout << "fired " << max_hops << " probes, collecting...\n";
    std::cout << std::flush;

    // Fire all probes at once: hop i gets TTL i, sequence i.
    for (int ttl = 1; ttl <= max_hops; ++ttl)
    {
        Clock::time_point sent;
        if (send_probe(fd, dest, ttl, ident, ttl, sent))
        {
            probes[ttl].sent_at = sent;
        }
    }

    // Collect replies for the first round.
    collect(fd, probes, max_hops, ident, Clock::now() + GLOBAL_TIMEOUT);

    // Retry each probe that got no reply, exactly once.
    for (int ttl = 1; ttl <= max_hops; ++ttl)
    {
        if (!probes[ttl].replied)
        {
            Clock::time_point sent;
            if (send_probe(fd, dest, ttl, ident, ttl, sent))
            {
                probes[ttl].sent_at = sent;
            }
        }
    }

    // Collect replies for the retried probes.
    collect(fd, probes, max_hops, ident, Clock::now() + GLOBAL_TIMEOUT);

    // Report, arranged by hop (ttl).
    for (int ttl = 1; ttl <= max_hops; ++ttl)
    {
        std::cout << std::setw(2) << ttl << "  ";
        const ProbeInfo& p = probes[ttl];
        if (p.replied)
        {
            std::cout << p.from << "  " << std::fixed << std::setprecision(3)
                      << p.rtt_ms << "ms";
        }
        else
        {
            std::cout << "*";
        }
        std::cout << "\n";

        // The destination answered: report that hop and discard the rest.
        if (p.replied && p.from == dest_ip)
        {
            break;
        }
    }

    close(fd);
    return 0;
}
