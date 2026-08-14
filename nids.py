from scapy.all import sniff, IP, TCP, ICMP
from datetime import datetime
from rules import SUSPICIOUS_PORTS, ICMP_ALERT

LOG_FILE = "alerts.log"


def log_alert(message):
    time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert = f"[{time}] ALERT: {message}"

    print(alert)

    with open(LOG_FILE, "a") as file:
        file.write(alert + "\n")


def packet_handler(packet):

    if IP not in packet:
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    print(f"Packet: {source_ip} -> {destination_ip}")

    # ICMP detection
    if ICMP in packet and ICMP_ALERT:
        log_alert(
            f"ICMP Traffic Detected | "
            f"Source: {source_ip} | "
            f"Destination: {destination_ip}"
        )

    # TCP suspicious port detection
    if TCP in packet:

        destination_port = packet[TCP].dport

        if destination_port in SUSPICIOUS_PORTS:
            log_alert(
                f"Suspicious TCP Port Detected | "
                f"Source: {source_ip} | "
                f"Destination: {destination_ip} | "
                f"Port: {destination_port}"
            )


print("=" * 55)
print("        NETWORK INTRUSION DETECTION SYSTEM")
print("=" * 55)
print("Monitoring started...")
print("Generate some traffic to test the system.")
print("Press CTRL+C to stop.")
print()

try:
    sniff(
        prn=packet_handler,
        store=False
    )

except PermissionError:
    print("ERROR: Run VS Code as Administrator.")

except KeyboardInterrupt:
    print("\nMonitoring stopped.")