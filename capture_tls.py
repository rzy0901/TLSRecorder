import pyshark
import sqlite3
import argparse
import signal
import sys

active_sessions = {}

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
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tls_traffic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hello_id INTEGER,
            timestamp REAL,
            pkt_len INTEGER,
            FOREIGN KEY (hello_id) REFERENCES tls_client_hello(id)
        )
    ''')
    conn.commit()
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def ensure_list(x):
    return x if isinstance(x, list) else [x]

def insert_record(conn, src_ip, src_port, dst_ip, dst_port, protocol, sni):
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO tls_client_hello (src_ip, src_port, dst_ip, dst_port, protocol, sni, AC, Confidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (src_ip, src_port, dst_ip, dst_port, protocol, sni, None, None))
    conn.commit()
    return cursor.lastrowid

def insert_traffic(conn, hello_id, timestamp, pkt_len):
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO tls_traffic (hello_id, timestamp, pkt_len)
        VALUES (?, ?, ?)
    ''', (hello_id, timestamp, pkt_len))
    conn.commit()

def search_handshake_type(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if 'tls.handshake.type' in k and v == '1':
                return True
            if search_handshake_type(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if search_handshake_type(item):
                return True
    return False

def is_tls_client_hello(packet):
    if not hasattr(packet, "tls"):
        return False
    try:
        fields = packet.tls._all_fields
        if search_handshake_type(fields):
            return True
    except Exception as e:
        print(f"[DEBUG] Failed to parse TLS layer: {e}")
    return False

def is_quic_initial(packet):
    if not hasattr(packet, "quic"):
        return False
    try:
        fields = packet.quic._all_fields
        header_form = fields.get("quic.header_form")
        packet_type = fields.get("quic.long.packet_type")

        if header_form == "1" and packet_type == "0":
            return True
    except Exception as e:
        print(f"[DEBUG] Failed to parse QUIC layer: {e}")
    return False

def extract_sni(packet):
    try:
        if hasattr(packet, "tls"):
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
        if hasattr(packet, "quic"):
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
    display_filter = f'''
    (tls.handshake.type == 1 and ip.src == {host_ip})||(((ip.dst == {host_ip}) && (_ws.col.protocol == "QUIC")) && (quic.header_form == 0 && quic))||(((tls.record.content_type == 23 || tls.record.opaque_type == 23) && ip.dst == {host_ip}))'''.strip()

    print(f"[INFO] Starting capture on interface {interface}\nFilter:\n{display_filter}\n")

    capture = pyshark.LiveCapture(
        interface=interface,
        display_filter=display_filter,
        use_json=True,
        custom_parameters=["-d", "udp.port==443,quic"]
    )

    for packet in capture.sniff_continuously():
        try:
            ts = float(packet.sniff_timestamp)
            if not hasattr(packet, 'ip'):
                continue

            src_ip = packet.ip.src
            dst_ip = packet.ip.dst
            proto = packet.transport_layer
            src_port = getattr(packet[proto.lower()], 'srcport', None)
            dst_port = getattr(packet[proto.lower()], 'dstport', None)

            if src_ip == host_ip and (is_tls_client_hello(packet) or is_quic_initial(packet)):
                sni = extract_sni(packet)
                hello_id = insert_record(conn, src_ip, src_port, dst_ip, dst_port, proto, sni)
                # active_sessions[(src_ip, src_port, dst_ip, dst_port)] = hello_id
                active_sessions[(dst_ip, dst_port, src_ip, src_port)] = hello_id
                print(f"[HELLO] {proto} hello_id={hello_id} {src_ip}:{src_port}->{dst_ip}:{dst_port} SNI={sni}")
                continue

            key = (src_ip, src_port, dst_ip, dst_port)
            
            if dst_ip == host_ip and key in active_sessions:

                if hasattr(packet, "tls"):
                    ctype = getattr(packet.tls.record, "content_type", None)
                    otype = getattr(packet.tls.record, "opaque_type", None)
                    if ctype == "23" or otype == "23":
                        pkt_len = int(packet.length)
                        insert_traffic(conn, active_sessions[key], ts, pkt_len)
                        print(f"[DOWNLINK-TLS] id={active_sessions[key]} len={pkt_len}")
                        continue

                if hasattr(packet, "quic"):
                    if getattr(packet.quic, "header_form", None) == "0" or getattr(packet.quic.short, "header_form", None) == "0":
                        pkt_len = int(packet.length)
                        insert_traffic(conn, active_sessions[key], ts, pkt_len)
                        print(f"[DOWNLINK-QUIC] id={active_sessions[key]} len={pkt_len}")
                        continue

        except Exception as e:
            print(f"[WARN] Failed to parse packet: {e}")

def main():
    parser = argparse.ArgumentParser(description="Capture TLS/QUIC ClientHello and downlink traffic")
    parser.add_argument("-i", "--interface", required=True, help="Network interface")
    parser.add_argument("--host-ip", required=True, help="Client IP address")
    parser.add_argument("--db", default="tls_clienthello.db", help="SQLite DB path")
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