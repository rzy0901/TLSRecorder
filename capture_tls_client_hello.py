import pyshark
import sqlite3
import argparse
import os
import signal
import sys

def init_db(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tls_client_hello (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT,
            src_port INTEGER,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            sni TEXT,
            AC TEXT,
            Confidence REAL
        )
    ''')
    conn.commit()
    return conn

def ensure_list(x):
    if isinstance(x, list):
        return x
    else:
        return [x]

def insert_record(conn, src_ip, src_port, dst_ip, dst_port, protocol, sni):
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO tls_client_hello (src_ip, src_port, dst_ip, dst_port, protocol, sni, AC, Confidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (src_ip, src_port, dst_ip, dst_port, protocol, sni, None, None))
    conn.commit()

def extract_sni(packet):
    try:
        # ---- Case 1: Standard TLS ClientHello ----
        if hasattr(packet, "tls"):
            # print("[DEBUG] is_tls_client_hello:", is_tls_client_hello(packet))
            fields = packet.tls._all_fields
            if "tls.handshake.extension" in fields:
                for ext in ensure_list(fields["tls.handshake.extension"]):
                    if "Server Name Indication extension" in ext:
                        return ext["Server Name Indication extension"].get(
                            "tls.handshake.extensions_server_name"
                        )

            if "tls.record" in fields:
                for record in ensure_list(fields["tls.record"]):
                    if isinstance(record, dict) and "tls.handshake" in record:
                        hs = record["tls.handshake"]
                        if "tls.handshake.extension" in hs:
                            for ext in ensure_list(hs["tls.handshake.extension"]):
                                if "Server Name Indication extension" in ext:
                                    return ext["Server Name Indication extension"].get(
                                        "tls.handshake.extensions_server_name"
                                    )
                                
        # ---- Case 2: QUIC ClientHello (in quic.frame) ----
        if hasattr(packet, "quic"):
            # print("[DEBUG] is_quic_initial:", is_quic_initial(packet))
            qfields = packet.quic._all_fields
            if "quic.frame" in qfields:
                for frame in ensure_list(qfields["quic.frame"]):
                    if isinstance(frame, dict) and "tls" in frame:
                        tls = frame["tls"]
                        if "tls.handshake" in tls:
                            for hs in ensure_list(tls["tls.handshake"]):
                                if isinstance(hs, dict) and "tls.handshake.extension" in hs:
                                    for ext in ensure_list(hs["tls.handshake.extension"]):
                                        if "Server Name Indication extension" in ext:
                                            return ext["Server Name Indication extension"].get(
                                                "tls.handshake.extensions_server_name"
                                            )
        return None
    except Exception as e:
        print(f"[WARN] extract_sni error: {e}")
        return None

def capture_packets(interface, host_ip, conn):
    display_filter = f'tls.handshake.type == 1 and ip.src == {host_ip}'
    print(f"[INFO] Starting capture on interface {interface} filter={display_filter}")
    
    capture = pyshark.LiveCapture(
        interface=interface,
        display_filter=display_filter,
        use_json=True,
        custom_parameters=[
            "-d", "udp.port==443,quic"   # Decode UDP 443 as QUIC
        ]
    )

    for packet in capture.sniff_continuously():
        try:
            ip_layer = packet.ip
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = packet.transport_layer
            src_port = getattr(packet[proto.lower()], 'srcport', None)
            dst_port = getattr(packet[proto.lower()], 'dstport', None)

            sni = None
            try:
                sni = extract_sni(packet)
            except AttributeError:
                pass

            insert_record(conn, src_ip, src_port, dst_ip, dst_port, proto, sni)
            print(f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}, protocol={proto}, SNI={sni}")
        except Exception as e:
            print(f"[WARN] Failed to parse packet: {e}")


def main():
    parser = argparse.ArgumentParser(description="Capture TLS ClientHello (with SNI) and save to SQLite DB")
    parser.add_argument("-i", "--interface", required=True, help="Network interface to capture on")
    parser.add_argument("--host-ip", required=True, help="Filter only packets with this src IP")
    parser.add_argument("--db", default="tls_clienthello.db", help="SQLite database path")
    args = parser.parse_args()

    conn = init_db(args.db)

    def signal_handler(sig, frame):
        print("[INFO] Stopping capture...")
        conn.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    capture_packets(args.interface, args.host_ip, conn)


if __name__ == "__main__":
    main()