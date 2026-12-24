import argparse
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


def matches(frame, port):
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return False
    ihl = (frame[14] & 0x0F) * 4
    if frame[23] != 17:
        return False
    src, dst = struct.unpack("!HH", frame[14 + ihl:18 + ihl])
    return port in (src, dst)


def capture(interface, port, path, stop):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((interface, 0))
    sock.settimeout(0.2)
    count = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        f.flush()
        while not stop["now"]:
            try:
                frame, address = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            if address[2] == PACKET_OUTGOING or not matches(frame, port):
                continue
            now = time.time()
            f.write(struct.pack("<IIII", int(now), int((now % 1) * 1_000_000), len(frame), len(frame)))
            f.write(frame)
            f.flush()
            count += 1
    sock.close()
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="lo")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    stop = {"now": False}

    def halt(*_):
        stop["now"] = True

    signal.signal(signal.SIGINT, halt)
    signal.signal(signal.SIGTERM, halt)
    count = capture(args.interface, args.port, args.out, stop)
    print(f"captured {count} packets to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
