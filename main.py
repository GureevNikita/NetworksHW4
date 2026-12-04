import argparse
import re
import socket
import time

from scapy.layers.inet import TCP, UDP, IP, ICMP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6EchoReply
from scapy.sendrecv import sr1

DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_HOPS = 67
DEFAULT_PORT = 67


def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("-p", "--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("-n", "--max-requests", type=int, default=DEFAULT_MAX_HOPS)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("ip_address")
    parser.add_argument("protocol", choices=("tcp", "udp", "icmp"))
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("таймаут >=0")
    if not 1 <= args.port <= 65535:
        parser.error("1<= порт <= 65535 ")
    if args.max_requests <= 0:
        parser.error("n > 0")
    return args


def get_ip_and_version(value):
    try:
        info = socket.getaddrinfo(value, None, socket.AF_UNSPEC, socket.SOCK_DGRAM)
        #               подойдет любая версия IP  A(ddres)F(family)_UNSPEC(ified)  UDP
    except Exception as e:
        raise ValueError(f"возникли проблемы с резолвингом {e}")

    family, _, _, _, sockaddr = info[0]  # (family, type, proto, canonname, sockaddr)
    return sockaddr[0], family


def create_request(target, family, protocol, ttl, port):
    if family == socket.AF_INET6:
        network = IPv6(dst=target, hlim=ttl)  # hop lim по факту хоп это тот же ttl, только нормально названный
        if protocol == "icmp":
            return network / ICMPv6EchoRequest(id=0x1234, seq=ttl)
            # id любое 16битное число, seq - ttl'тый номер пакета
        if protocol == "tcp":
            return network / TCP(dport=port, sport=40000 + ttl,
                                 flags="S")  # привязываем source port к ttl (чтобы потом понять от какого hop'а ttl'а, что пришло) и c SYN флагом

        return network / UDP(dport=port, sport=40000 + ttl)

    network = IP(dst=target, ttl=ttl)
    if protocol == "icmp":
        return network / ICMP(type="echo-request", id=0x1234, seq=ttl)
    if protocol == "tcp":
        return network / TCP(dport=port, sport=40000 + ttl, flags="S")  # SYN пакет
    return network / UDP(dport=port, sport=40000 + ttl)


# ip адрес из полученного пакета
def get_ip_from_response(response):
    if response is None:
        return None
    if response.haslayer(IPv6):
        return response[IPv6].src
    if response.haslayer(IP):
        return response[IP].src
    return None


def is_response_target(response, target, protocol):
    if response is None or get_ip_from_response(response) != target:
        return False
    if protocol == "tcp":
        return response.haslayer(TCP)
    if protocol == "icmp":
        return response.haslayer(ICMP) or response.haslayer(ICMPv6EchoReply)
    return True  # т.к. нас устроит любой ответ с UDP


# определение ASN для ip'шника
def get_asn_from_addr(address, timeout):
    if not address:
        return "-"

    query = f"{address}\r\n".encode("ascii")  # WHOIS принимает запрос в ascii
    pending = ["whois.arin.net"]
    visited = set()
    while pending:
        server = pending.pop(0)

        #  whois://whois.ripe.net/ -> whois.ripe.net
        server = server.removeprefix("whois://").rstrip("/").lower()

        # скипаем пустые и уже посещенные сервера
        if not server or server in visited:
            continue

        visited.add(server)

        try:
            with socket.create_connection((server, 43), timeout=timeout) as sock:
                sock.sendall(query)
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
        except Exception:
            continue

        answer = b"".join(chunks).decode("utf-8",
                                         errors="replace")  # можно и без replace, но тогда будет падать программа, а не ломаться декодирование и все
        # возможные варианты ответа
        # whois: whois.ripe.net
        # ReferralServer: whois://whois.apnic.net
        referrals = re.findall(r"(?im)^\s*(?:whois|referralserver):\s*(\S+)", answer)

        for referral in referrals:
            referral = referral.removeprefix("whois://").rstrip("/").lower()

            if referral and referral not in visited and referral not in pending:  # если нашли что-то и это что-то не было до этого
                pending.append(referral)

        # возможные варианты ответа WHOIS AS(Autonomous System)
        # origin: AS12345
        # originAS: AS12345
        # aut-num: AS12345
        match = re.search(r"(?im)^\s*(?:origin(?:as)?|aut-num):\s*(AS\d+)", answer)

        if match:
            return match.group(1).upper()

    return "-"


def format_answer(number, address, elapsed_ms, asn):
    if address is None:
        return f"{number} *"
    result = f"{number} {address}"
    if asn is not None:
        result += f" [{asn}]"
    result += f" [{elapsed_ms:.2f}ms]"
    return result


def get_trace(target, family, protocol, timeout, max_hops, port, verbose):
    # посылает TTL от1 до максимума или до конечного узла
    for ttl in range(1, max_hops + 1):
        packet = create_request(target, family, protocol, ttl, port)
        started = time.perf_counter()
        try:
            response = sr1(packet, timeout=timeout, verbose=0)
        except Exception as e:
            raise RuntimeError(f"{e}")
        elapsed = (time.perf_counter() - started) * 1000
        address = get_ip_from_response(response)
        asn = get_asn_from_addr(address, timeout) if verbose and address else None
        print(format_answer(ttl, address, elapsed if address else None, asn))
        if is_response_target(response, target, protocol):
            break


def main():
    args = parse_arguments()
    target, family = get_ip_and_version(args.ip_address)
    get_trace(target, family, args.protocol, args.timeout, args.max_requests,
              args.port, args.verbose)


if __name__ == "__main__":
    main()
