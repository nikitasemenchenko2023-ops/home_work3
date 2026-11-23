#!/usr/bin/env python3
import argparse
import ipaddress
import os
import random
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable, List, Optional, Set, Tuple


from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.sendrecv import send, sr1
from scapy.config import conf

conf.verb = 0


def parse_port_spec(spec: str) -> Set[Tuple[str, int]]:
    """
    Разбирает спецификацию вида:
      - 'tcp' -> все порты 1..65535 для tcp
      - 'udp/40000' -> {('udp', 40000)}
      - 'udp/3000-3100,3200,3300-4000' -> множество пар ('udp', порт)
    """
    if "/" not in spec:
        proto = spec.lower()
        if proto not in ("tcp", "udp"):
            raise ValueError(f"Неподдерживаемый протокол или формат: '{spec}'")
        return {(proto, port) for port in range(1, 65536)}

    proto_raw, ports_raw = spec.split("/", 1)
    proto = proto_raw.lower()
    if proto not in ("tcp", "udp"):
        raise ValueError(f"Неподдерживаемый протокол: '{proto_raw}'")

    if not ports_raw.strip():
        raise ValueError(f"Пустой список портов в спецификации: '{spec}'")

    targets: Set[Tuple[str, int]] = set()
    for part in ports_raw.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Пустой элемент списка портов в '{spec}'")

        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start = int(bounds[0])
                end = int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"Некорректный диапазон портов '{part}'") from exc

            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Диапазон вне допустимых границ 1..65535: '{part}'")

            for port in range(start, end + 1):
                targets.add((proto, port))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"Некорректный порт '{part}'") from exc

            if not (1 <= port <= 65535):
                raise ValueError(f"Порт вне допустимых границ 1..65535: '{part}'")

            targets.add((proto, port))

    return targets


def build_targets(specs: Iterable[str]) -> List[Tuple[str, int]]:
    """
    Формирует отсортированный список уникальных целей (proto, port).
    """
    spec_list = list(specs)
    all_targets: Set[Tuple[str, int]] = set()

    if not spec_list:
        for port in range(1, 1025):
            all_targets.add(("tcp", port))
            all_targets.add(("udp", port))
    else:
        for spec in spec_list:
            all_targets |= parse_port_spec(spec)

    return sorted(all_targets, key=lambda item: (item[1], item[0]))


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="portscan",
        description="TCP SYN и UDP сканер портов",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Таймаут ожидания ответа в секундах (по умолчанию 2с)",
    )
    parser.add_argument(
        "-j",
        "--num-threads",
        type=int,
        default=10,
        help="Число потоков",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Подробный режим",
    )
    parser.add_argument(
        "-g",
        "--guess",
        action="store_true",
        help="Определение протокола прикладного уровня",
    )
    parser.add_argument(
        "ip_address",
        help="Целевой IP-адрес",
    )
    parser.add_argument(
        "specs",
        nargs="*",
        help="Спецификации вида {tcp|udp}[/[PORT|PORT-PORT],...]",
    )

    args = parser.parse_args(argv)

    try:
        ipaddress.ip_address(args.ip_address)
    except ValueError as exc:
        parser.error(f"Некорректный IP-адрес '{args.ip_address}': {exc}")

    if args.timeout <= 0:
        parser.error("--timeout должен быть больше 0")

    if args.num_threads < 1:
        parser.error("--num-threads должен быть не меньше 1")

    return args


def scan_tcp_syn(ip: str, port: int, timeout: float) -> Optional[Tuple[str, int]]:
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
        return ("TCP", port)

    return None


def scan_udp(ip: str, port: int, timeout: float) -> Optional[Tuple[str, int]]:
    sport = random.randint(1025, 65535)
    udp_pkt = IP(dst=ip) / UDP(sport=sport, dport=port)
    resp = sr1(udp_pkt, timeout=timeout, verbose=0)

    if resp is None:
        return ("UDP", port)

    if resp.haslayer(ICMP):
        icmp_resp = resp[ICMP]
        # Destination Unreachable (3), Port Unreachable (3) -> порт закрыт
        if icmp_resp.type == 3 and icmp_resp.code == 3:
            return None

    if resp.haslayer(UDP):
        return ("UDP", port)

    return None


def scan_target(ip: str, proto: str, port: int, timeout: float) -> Optional[Tuple[str, int]]:
    if proto == "tcp":
        return scan_tcp_syn(ip, port, timeout)
    if proto == "udp":
        return scan_udp(ip, port, timeout)
    return None


def main(argv: List[str]) -> int:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            "Ошибка: для работы scapy с raw-сокетами требуются права root (запустите через sudo).",
            file=sys.stderr,
        )
        return 1

    args = parse_args(argv)

    try:
        targets = build_targets(args.specs)
    except ValueError as exc:
        print(f"Ошибка в параметрах запуска: {exc}", file=sys.stderr)
        return 2

    found: List[Tuple[str, int]] = []

    with ThreadPoolExecutor(max_workers=args.num_threads) as executor:
        futures = [
            executor.submit(scan_target, args.ip_address, proto, port, args.timeout)
            for proto, port in targets
        ]
        for future in as_completed(futures):
            res = future.result()
            if res is not None:
                found.append(res)

    found.sort(key=lambda item: (item[1], item[0]))

    for proto, port in found:
        print(f"{proto} {port}")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))