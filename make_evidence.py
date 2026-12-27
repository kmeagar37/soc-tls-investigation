"""Write a Wireshark fixture with real TLS records and simulated TCP framing."""
import ipaddress
import json
from pathlib import Path
import ssl
import struct
import subprocess
from tempfile import TemporaryDirectory

CLIENT = ipaddress.IPv4Address("192.0.2.10").packed
SERVER = ipaddress.IPv4Address("192.0.2.20").packed
EXPECTED_HOST = "portal.example.test"
CERT_HOST = "staging.example.test"
BASE_TIME = 1798376400


def checksum(data):
    padded = data + (b"\0" if len(data) % 2 else b"")
    total = sum(struct.unpack(f"!{len(padded) // 2}H", padded))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class Fixture:
    def __init__(self, file):
        self.file = file
        self.number = 0
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))

    def packet(self, direction, client_port, sequence, ack, flags, payload=b""):
        src, dst = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        ports = (client_port, 443) if direction == 0 else (443, client_port)
        tcp = struct.pack("!HHIIBBHHH", *ports, sequence, ack, 0x50, flags, 64240, 0, 0)
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp) + len(payload))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
        self.number += 1
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload),
                         self.number, 0x4000, 64, 6, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        packet = ip + tcp + payload
        seconds, microseconds = divmod((self.number - 1) * 10000, 1000000)
        self.file.write(struct.pack("<IIII", BASE_TIME + seconds, microseconds,
                                    len(packet), len(packet)) + packet)
        return self.number


def context(directory, prefix, hostname):
    key = directory / f"{prefix}.key"
    cert = directory / f"{prefix}.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(cert, key)
    return server, cert


def handshake(fixture, server_context, certificate, port):
    client_context = ssl.create_default_context(cafile=str(certificate))
    client_context.minimum_version = ssl.TLSVersion.TLSv1_3
    inbound = [ssl.MemoryBIO(), ssl.MemoryBIO()]
    outbound = [ssl.MemoryBIO(), ssl.MemoryBIO()]
    peers = [
        client_context.wrap_bio(inbound[0], outbound[0], server_hostname=EXPECTED_HOST),
        server_context.wrap_bio(inbound[1], outbound[1], server_side=True),
    ]
    seq = [1000, 5000]
    first_frame = fixture.packet(0, port, seq[0], 0, 0x02)
    seq[0] += 1
    fixture.packet(1, port, seq[1], seq[0], 0x12)
    seq[1] += 1
    fixture.packet(0, port, seq[0], seq[1], 0x10)
    complete = [False, False]
    failure = None
    ranges = []

    def forward(side):
        data = outbound[side].read()
        if not data:
            return
        first = fixture.number + 1
        for start in range(0, len(data), 1200):
            chunk = data[start:start + 1200]
            fixture.packet(side, port, seq[side], seq[1 - side], 0x18, chunk)
            seq[side] += len(chunk)
        inbound[1 - side].write(data)
        ranges.append({"direction": ["client to server", "server to client"][side],
                       "first_frame": first, "last_frame": fixture.number})

    for _ in range(10):
        for side, peer in enumerate(peers):
            if complete[side]:
                continue
            try:
                peer.do_handshake()
                complete[side] = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLCertVerificationError as error:
                if side != 0:
                    raise
                failure = {"verify_code": error.verify_code, "message": error.verify_message}
            forward(side)
            if failure:
                break
        if failure or all(complete):
            break
    if not failure and not all(complete):
        raise RuntimeError("Handshake did not complete")

    result = {"client_port": port, "requested_hostname": EXPECTED_HOST,
              "first_frame": first_frame, "tls_record_frames": ranges}
    if failure:
        result["verification_error"] = failure
    else:
        result["tls_version"] = peers[0].version()
        result["verified_san"] = peers[0].getpeercert()["subjectAltName"]
    return result


def main():
    with TemporaryDirectory(prefix="soc-tls-") as temp:
        directory = Path(temp)
        wrong, wrong_cert = context(directory, "wrong", CERT_HOST)
        correct, correct_cert = context(directory, "correct", EXPECTED_HOST)
        observed_san = subprocess.run(
            ["openssl", "x509", "-in", str(wrong_cert), "-noout", "-ext", "subjectAltName"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        with Path("tls-investigation.pcap").open("wb") as file:
            fixture = Fixture(file)
            failed = handshake(fixture, wrong, wrong_cert, 51001)
            recovered = handshake(fixture, correct, correct_cert, 51002)
        if failed.get("verification_error", {}).get("verify_code") != 62:
            raise RuntimeError("Expected an OpenSSL hostname mismatch")
        if recovered.get("tls_version") != "TLSv1.3":
            raise RuntimeError("Expected a verified TLS 1.3 handshake")
        results = {
            "packet_source": "Simulated IPv4/TCP framing with real TLS records from Python/OpenSSL",
            "destination_ip": "192.0.2.20", "destination_port": 443,
            "failed_handshake": failed, "misbound_certificate_san": observed_san,
            "successful_retest": recovered, "packet_count": fixture.number,
        }
        Path("client-evidence.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
