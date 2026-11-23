import argparse
import ipaddress
from typing import Iterable, List, Set, Tuple


def parse_port_spec(spec: str) -> Set[Tuple[str, int]]:
    """
    Разбирает одну спецификацию вида:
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
    Собирает общий отсортированный список задач (proto, port) без дублей.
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