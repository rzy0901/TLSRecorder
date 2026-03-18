import sqlite3
import pandas as pd
import os

def export_tables_to_csv(db_path, output_dir):
    conn = sqlite3.connect(db_path)
    tables = ["tls_client_hello", "tls_traffic"]
    for table in tables:
        df = pd.read_sql_query(f"SELECT * FROM {table}", conn)
        csv_path = os.path.join(output_dir, f"{table}.csv")
        df.to_csv(csv_path, index=False)
        print(f"[INFO] Exported {table} to {csv_path}")
    conn.close()

if __name__ == "__main__":
    db_path = "multi_flow_test.db"
    output_dir = "multi_flow_test"
    export_tables_to_csv(db_path, output_dir)
    print("[INFO] All tables exported.")
