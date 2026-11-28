import argparse
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


ALL_PORTS = set(range(1, 65536))


def parse_ports(spec):
    if not spec:
        return sorted(ALL_PORTS)

    ports = set()

    for part in spec.split(","):
        if not part:
            raise ValueError("Пустой элемент списка портов")

        if "-" in part:
            bounds = part.split("-")

            if len(bounds) != 2:
                raise ValueError(f"Некорректный диапазон: {part}")

            start = int(bounds[0])
            end = int(bounds[1])

            if start > end:
                raise ValueError(f"Некорректный диапазон: {part}")

            if start < 1 or end > 65535:
                raise ValueError(f"Порт вне диапазона: {part}")

            ports.update(range(start, end + 1))

        else:
            port = int(part)

            if not 1 <= port <= 65535:
                raise ValueError(f"Некорректный порт: {port}")

            ports.add(port)

    return sorted(ports)


def parse_targets(targets):
    result = {
        "tcp": set(),
        "udp": set()
    }

    if not targets:
        result["tcp"] = ALL_PORTS.copy()
        result["udp"] = ALL_PORTS.copy()
        return result

    for target in targets:
        target = target.lower()

        if "/" in target:
            protocol, ports_spec = target.split("/", 1)

            if protocol == "":
                protocols = ("tcp", "udp")
            elif protocol in ("tcp", "udp"):
                protocols = (protocol,)
            else:
                raise ValueError(
                    f"Неизвестный протокол: {protocol}"
                )

            ports = parse_ports(ports_spec)

        elif target in ("tcp", "udp"):
            protocols = (target,)
            ports = parse_ports(None)

        else:
            protocols = ("tcp", "udp")
            ports = parse_ports(target)

        for protocol in protocols:
            result[protocol].update(ports)

    return result


def scan_tcp(ip, port, timeout):
    try:
        start = time.perf_counter()

        with socket.create_connection(
            (ip, port),
            timeout=timeout
        ):
            elapsed = (time.perf_counter() - start) * 1000

            return {
                "protocol": "TCP",
                "port": port,
                "time": elapsed
            }

    except (OSError, socket.timeout):
        return None


def scan_udp(ip, port, timeout):
    try:
        address_info = socket.getaddrinfo(
            ip, port, type=socket.SOCK_DGRAM
        )[0]

        family, socktype, proto, _, address = address_info

        with socket.socket(family, socktype, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            sock.send(b"\x00")

            data = sock.recv(1024)

            if data is not None:
                return {
                    "protocol": "UDP",
                    "port": port,
                    "time": None
                }

    except socket.timeout:
        return None

    except OSError:
        return None

    return None


def scan_port(ip, protocol, port, timeout):
    if protocol == "tcp":
        return scan_tcp(ip, port, timeout)

    return scan_udp(ip, port, timeout)


def main():
    parser = argparse.ArgumentParser(
        description="TCP/UDP Port Scanner"
    )
    parser.add_argument(
        "ip",
        help="IP-адрес целевого устройства"
    )

    parser.add_argument(
        "targets",
        nargs="*",
        help="Протоколы и порты: tcp/80, udp/53, 80 или tcp"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Таймаут в секундах (по умолчанию 2)"
    )

    parser.add_argument(
        "-j",
        "--num-threads",
        type=int,
        default=100,
        help="Количество потоков (по умолчанию 100)"
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Вывод времени TCP-сканирования"
    )


    args = parser.parse_args()
    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        parser.error("Некорректный IP-адрес")

    if args.timeout <= 0:
        parser.error("Таймаут должен быть положительным")

    if args.num_threads < 1:
        parser.error("Количество потоков должно быть больше нуля")

    try:
        targets = parse_targets(args.targets)
    except ValueError as error:
        parser.error(str(error))

    tasks = []

    for protocol in ("tcp", "udp"):
        for port in sorted(targets[protocol]):
            tasks.append((protocol, port))

    print(
        f"Сканирование {args.ip}: "
        f"TCP={len(targets['tcp'])}, "
        f"UDP={len(targets['udp'])}"
    )

    results = []

    with ThreadPoolExecutor(
        max_workers=args.num_threads
    ) as executor:

        futures = [
            executor.submit(
                scan_port,
                args.ip,
                protocol,
                port,
                args.timeout
            )
            for protocol, port in tasks
        ]

        for future in as_completed(futures):
            result = future.result()

            if result is not None:
                results.append(result)

    results.sort(
        key=lambda item: (
            item["protocol"],
            item["port"]
        )
    )

    for result in results:
        protocol = result["protocol"]
        port = result["port"]

        output = f"{protocol} {port}"

        if args.verbose and protocol == "TCP":
            output += f" {result['time']:.2f}"


        print(output)


if __name__ == "__main__":
    main()