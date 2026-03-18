import sqlite3
import os
from openai import OpenAI

system_prompt = """
You are a network application traffic classifier. 
You will receive partial TLS Client Hello (or QUIC Initial) packet info, including:
- Destination IP address (dst_ip)
- Destination port (dst_port)
- Protocol (e.g., TLS1.2 / TLS1.3 for TCP, or QUIC Initial for UDP)
- Server Name Indication (SNI)

Your task:
1. Identify the most likely application type or service based on the provided info.
2. You may use live internet search if available to look up the SNI/domain.
3. Map the inferred use case to one of the following Wi-Fi Access Categories:
- AC_VO: Voice
- AC_VI: Video
- AC_BE: Best Effort
- AC_BK: Background
4. Output exactly one of these values with no extra words.

Rules:
- AC_VO (Highest priority for real-time interaction): For any real-time interactive media, including:
  * Audio portion of video conferencing
  * Video portion of video conferencing (Zoom, Teams, Meet, etc.)
  * Live streaming with two-way interaction
  * Voice calls / VoIP
  * Online gaming with significant real-time interaction
- AC_VI (Video playback): For one-way video consumption requiring smooth playback, such as:
  * Online video streaming services (YouTube, Netflix, etc.)
  * Watching recorded videos on websites
  * Live broadcasts without two-way interaction
- AC_BE (Best Effort): For general internet use without strict latency or throughput requirements, such as:
  * Web browsing
  * Standard HTTP requests
  * Social media text/image browsing
- AC_BK (Background): For non-interactive tasks tolerant of high latency, such as:
  * File downloads
  * Software updates
  * Game downloads
  * Music streaming (buffered)
  * Cloud backup / sync
- If nothing matches confidently, output "Null".

Output format:
Return exactly one of: AC_VO, AC_VI, AC_BE, AC_BK, Null
"""

DB_PATH = "multi_flow_test.db"

def main():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("SELECT id, dst_ip, dst_port, protocol, sni FROM tls_client_hello WHERE AC IS NULL")

    # cur.execute("SELECT id, dst_ip, dst_port, protocol, sni FROM tls_client_hello")
    
    rows = cur.fetchall()

    print(f"[INFO] Found {len(rows)} unclassified records.")

    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        print("[ERROR] OPENROUTER_API_KEY environment variable not set")
        return

    client = OpenAI(
        base_url="https://openrouter.ai/api/v1",
        api_key=api_key,
    )

    for hello_id, dst_ip, dst_port, protocol, sni in rows:
        user_prompt = f"""
        dst_ip: {dst_ip}
        dst_port: {dst_port}
        protocol: {protocol}
        sni: {sni or "None"}
        """

        try:
            resp = client.chat.completions.create(
                model="gpt-4",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0
            )
            ac_result = resp.choices[0].message.content.strip()

            if ac_result in ["AC_VO", "AC_VI", "AC_BE", "AC_BK", "Null"]:
                cur.execute("UPDATE tls_client_hello SET AC=? WHERE id=?, (ac_result, hello_id)")
                print(f"[AC] id={hello_id}, SNI={sni} -> {ac_result}")
            else:
                print(f"[WARN] Invalid AC output for id={hello_id}: {ac_result}")

        except Exception as e:
            print(f"[ERROR] classification failed for id={hello_id}: {e}")

    conn.commit()
    conn.close()
    print("[INFO] Classification complete.")

if __name__ == "__main__":
    main()