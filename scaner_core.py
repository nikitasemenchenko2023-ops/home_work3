import logging
import random
from typing import Optional

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.sendrecv import send, sr1
from scapy.config import conf

conf.verb = 0


def scan_tcp_syn(ip: str, port: int, timeout: float) -> Optional[str]:
    """
    Выполняет TCP SYN-сканирование одного порта.
    Возвращает 'TCP <port>', если порт открыт, иначе None.
    """
    sport = random.randint(1025, 65535)
    seq = random.randint(0, (1 << 32) - 1)

    syn_pkt = IP(dst=ip) / TCP(sport=sport, dport=port, flags="S", seq=seq)
    resp = sr1(syn_pkt, timeout=timeout, verbose=0)

    if resp is None or not resp.haslayer(TCP):
        return None

    tcp_resp = resp[TCP]
    if (tcp_resp.flags & 0x12) == 0x12:
        rst_pkt = IP(dst=ip) / TCP(
            sport=tcp_resp.dport,
            dport=port,
            seq=tcp_resp.ack,
            flags="R",
        )
        send(rst_pkt, verbose=0)
        return f"TCP {port}"

    return None


def scan_udp(ip: str, port: int, timeout: float) -> Optional[str]:
    """
    Выполняет UDP-сканирование одного порта.
    Возвращает 'UDP <port>', если порт открыт (или нет ICMP Port Unreachable за timeout),
    иначе None.
    """
    sport = random.randint(1025, 65535)
    udp_pkt = IP(dst=ip) / UDP(sport=sport, dport=port)
    resp = sr1(udp_pkt, timeout=timeout, verbose=0)

    if resp is None:
        return f"UDP {port}"

    if resp.haslayer(ICMP):
        icmp_resp = resp[ICMP]
        if icmp_resp.type == 3 and icmp_resp.code == 3:
            return None

    if resp.haslayer(UDP):
        return f"UDP {port}"

    return None


def scan_target(ip: str, proto: str, port: int, timeout: float) -> Optional[str]:
    if proto == "tcp":
        return scan_tcp_syn(ip, port, timeout)
    if proto == "udp":
        return scan_udp(ip, port, timeout)
    return None