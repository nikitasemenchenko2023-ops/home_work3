import socket
import threading

def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen()

    print(f"TCP server started on {port}")

    while True:
        conn, addr = s.accept()
        print(f"TCP connection from {addr}")
        conn.close()


def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))

    print(f"UDP server started on {port}")

    while True:
        data, addr = s.recvfrom(1024)
        print(f"UDP packet from {addr}: {data}")
        s.sendto(b"OK", addr)


threading.Thread(target=tcp_server, args=(8080,), daemon=True).start()
threading.Thread(target=udp_server, args=(9999,), daemon=True).start()

input("Servers running. Press Enter to stop...\n")