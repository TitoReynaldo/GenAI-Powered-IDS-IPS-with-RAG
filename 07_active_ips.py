import os
import time
import sqlite3
import re
from typing import Set

DB_PATH = "soc_alerts.db"
POLLING_INTERVAL = 3.0
WHITELIST_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "localhost", "192.168.1.3"}

PROCESSED_ALERTS: Set[int] = set()
BLOCKED_IPS: Set[str] = set()

def extract_src_ip(packet_summary: str) -> str:
    """Extrae la IP de origen buscando cualquier patrón IPv4 antes del símbolo '>'."""
    match = re.search(r'([0-9]{1,3}(?:\.[0-9]{1,3}){3})', packet_summary)
    if match:
        return match.group(1)
    return ""

def is_whitelisted(ip: str) -> bool:
    if ip in WHITELIST_IPS: return True
    if ip.startswith("169.254."): return True
    return False

def block_ip_in_firewall(ip: str):
    """Ejecuta el bloqueo real en el Firewall de Windows."""
    if is_whitelisted(ip):
        return

    if ip in BLOCKED_IPS:
        return

    rule_name = f"SOC_IPS_BLOCK_{ip.replace('.', '_')}"
    print(f"\n[!] 🛡️ ACCIÓN IPS DETONADA: Aislamiento Perimetral -> {ip}")
    
    try:
        os.system(f'netsh advfirewall firewall add rule name="{rule_name}_IN" dir=in action=block remoteip={ip} enable=yes')
        os.system(f'netsh advfirewall firewall add rule name="{rule_name}_OUT" dir=out action=block remoteip={ip} enable=yes')
        
        BLOCKED_IPS.add(ip)
        print(f"[+] BLOQUEO EXITOSO: Reglas inyectadas para {ip}.")
    except Exception as e:
        print(f"[!] Error ejecutando netsh: {e}")

def monitor_alerts():
    """Escanea la base de datos buscando alertas maliciosas reales."""
    try:
        if not os.path.exists(DB_PATH): return
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT id, packet_data, model_diagnosis FROM security_alerts ORDER BY id DESC LIMIT 20")
        alerts = cursor.fetchall()
        conn.close()

        for alert_id, packet_data, diagnosis in alerts:
            if alert_id in PROCESSED_ALERTS: continue
            
            if "MALICIOSO" in diagnosis.upper() or "ATAQUE" in diagnosis.upper():
                src_ip = extract_src_ip(packet_data)

                if src_ip and not is_whitelisted(src_ip):
                    print(f"[*] Auditando Amenaza #{alert_id} | Vector: {src_ip}")
                    block_ip_in_firewall(src_ip)
            
            PROCESSED_ALERTS.add(alert_id)
                
    except Exception as e:
        print(f"[!] Error en el monitor IPS: {e}")

if __name__ == "__main__":
    print("="*80)
    print("[*] MONITOR IPS ACTIVO - ESPERANDO VECTORES DE ATAQUE...")
    print(f"[*] Base de datos: {os.path.abspath(DB_PATH)}")
    print("="*80)
    while True:
        monitor_alerts()
        time.sleep(POLLING_INTERVAL)
