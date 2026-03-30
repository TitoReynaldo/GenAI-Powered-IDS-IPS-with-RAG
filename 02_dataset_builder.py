import os
import json
import re
from scapy.all import rdpcap, IP, TCP, Raw

SIGNATURES = {
    "COBALT_STRIKE_BEACON": re.compile(b"GET /[a-zA-Z0-9]{4} HTTP/1.1.*User-Agent: Mozilla/5.0", re.DOTALL),
    "RANSOMWARE_WANNACRY": re.compile(b"\\x00\\x00\\x00\\x31\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00", re.DOTALL),
    "SQL_INJECTION": re.compile(b"(UNION SELECT|DROP TABLE|1=1--)", re.IGNORECASE)
}

def analyze_payload(pkt):
    """Inspección profunda (L7) y heurística de red (L3)."""
    
    if pkt.haslayer(IP) and (pkt[IP].flags == "MF" or pkt[IP].frag > 0):
        return {
            "diagnosis": f"TRÁFICO MALICIOSO. Se detecta fragmentación IP anómala (flags MF o fragment offset > 0) desde {pkt[IP].src}. Este patrón de superposición es la firma de un ataque DoS tipo Teardrop, diseñado para colapsar la pila TCP/IP del destino.",
            "summary": str(pkt.summary())
        }

    if not pkt.haslayer(Raw):
        return None
    
    payload = pkt[Raw].load
    src_ip = pkt[IP].src if pkt.haslayer(IP) else "UNKNOWN"
    dst_port = pkt[TCP].dport if pkt.haslayer(TCP) else "UNKNOWN"

    for attack_name, pattern in SIGNATURES.items():
        if pattern.search(payload):
            return {
                "diagnosis": f"TRÁFICO MALICIOSO. Se detecta firma de {attack_name} dirigida al puerto {dst_port} desde la IP {src_ip}. Posible fase de explotación.",
                "summary": str(pkt.summary()) + f" | Payload_Len: {len(payload)}"
            }
    return None

def build_advanced_dataset(pcap_file: str, output_file: str):
    print(f"[*] Procesando volcado de red: {pcap_file}")
    dataset = []
    
    packets = rdpcap(pcap_file)
    for pkt in packets:
            threat_data = analyze_payload(pkt)
            if threat_data:
                prompt = f"<s>[INST] Analiza el siguiente tráfico con DPI: {threat_data['summary']} [/INST] {threat_data['diagnosis']}</s>"
                dataset.append({"text": prompt})

    with open(output_file, 'w', encoding='utf-8') as f:
        for entry in dataset:
            f.write(json.dumps(entry) + '\n')
            
    print(f"[+] Corpus SFT generado: {len(dataset)} vectores de ataque avanzados.")

if __name__ == "__main__":
    if os.path.exists("mta_malware.pcap"):
        build_advanced_dataset("mta_malware.pcap", "sft_advanced.jsonl")
    else:
        print("[!] Archivo mta_malware.pcap no encontrado.")

