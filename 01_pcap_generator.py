from scapy.all import IP, UDP, TCP, Raw, wrpcap, Ether
import os

def generate_synthetic_malware_pcap():
    output_name = "mta_malware.pcap"
    print(f"[*] Generando dataset sintético de alta fidelidad: {output_name}")
    
    packets = []

    base_ip = IP(src="192.168.1.50", dst="10.0.0.1", flags="MF")
    packets.append(base_ip / UDP(sport=123, dport=80) / Raw(load="X"*20))
    packets.append(IP(src="192.168.1.50", dst="10.0.0.1", flags="MF", frag=2) / Raw(load="Y"*20))
    packets.append(IP(src="192.168.1.50", dst="10.0.0.1", flags="", frag=1) / Raw(load="Z"*20))

    payload_cs = b"GET /ab2g HTTP/1.1\r\nHost: 10.0.0.5\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) CobaltStrike/4.0\r\n\r\n"
    pkt_cs = IP(src="192.168.1.100", dst="10.0.0.5") / TCP(sport=4444, dport=80, flags="PA") / Raw(load=payload_cs)
    packets.append(pkt_cs)

    payload_sqli = b"GET /products.php?id=1 UNION SELECT 1,username,password FROM users-- HTTP/1.1\r\nHost: target.local\r\n\r\n"
    pkt_sqli = IP(src="172.16.0.10", dst="10.0.0.20") / TCP(sport=5566, dport=80, flags="PA") / Raw(load=payload_sqli)
    packets.append(pkt_sqli)

    wrpcap(output_name, packets)
    
    file_size = os.path.getsize(output_name)
    print(f"[+] PCAP generado con éxito: {output_name} ({file_size} bytes)")
    print(f"[!] Contenido: 1 Teardrop, 1 Cobalt Strike, 1 SQL Injection.")

if __name__ == "__main__":
    generate_synthetic_malware_pcap()
