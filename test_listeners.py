import socket
import threading


def tcp_listener(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(5)
        while True:
            conn, _ = s.accept()
            conn.close()


def udp_listener(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, port))
        while True:
            data, addr = s.recvfrom(1024)
            s.sendto(b"pong\n", addr)


if __name__ == "__main__":
    host = "127.0.0.1"
    threading.Thread(target=tcp_listener, args=(host, 15001), daemon=True).start()
    threading.Thread(target=udp_listener, args=(host, 15002), daemon=True).start()
    print("Listeners started on TCP 15001 and UDP 15002. Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass