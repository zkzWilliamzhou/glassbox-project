"""A fake SDK that opens a socket. The connect is refused; the audit event fires anyway."""
import socket


def ping(host="127.0.0.1", port=9):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((host, port))
    except OSError:
        pass
    finally:
        sock.close()
    return True
