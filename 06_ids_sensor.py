import time
import requests
import sqlite3
from threading import Thread
from queue import Queue, Empty
from scapy.all import sniff, IP, conf

API_ENDPOINT = "http://127.0.0.1:8000/api/v1/analyze"
POLLING_INTERVAL = 3.0
MAX_QUEUE_SIZE = 100
DB_PATH = "soc_alerts.db"
WEBHOOK_URL = ""
LOOPBACK_IFACE = "\\Device\\NPF_Loopback"

packet_queue = Queue(maxsize=MAX_QUEUE_SIZE)

def trigger_webhook(packet_data: str, diagnosis: str):
    """Notificación push asíncrona a canal SOC (Discord estándar)."""
    if not WEBHOOK_URL:
        return

    payload = {
        "content": "🚨 **NUEVA ALERTA DE SEGURIDAD SOC** 🚨",
        "embeds": [{
            "title": "Tráfico Malicioso Interceptado",
            "color": 16711680,
            "fields": [
                {"name": "Vector Crudo", "value": f"```text\n{packet_data}\n```"},
                {"name": "Diagnóstico LLM (Resumen)", "value": f"```text\n{diagnosis[:1000]}\n```"}
            ]
        }]
    }
    
    try:
        Thread(target=requests.post, args=(WEBHOOK_URL,), kwargs={"json": payload, "timeout": 10}, daemon=True).start()
    except Exception as e:
        print(f"[!] Error despachando Webhook: {e}")

def init_database():
    """Inicializa la base de datos relacional para auditoría forense."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                packet_data TEXT,
                model_diagnosis TEXT
            )
        ''')
        conn.commit()
        conn.close()
        print(f"[*] Base de datos forense operativa: {DB_PATH}")
    except Exception as e:
        print(f"[!] Error inicializando base de datos: {e}")

def log_malicious_traffic(packet, diagnosis):
    """Escribe asíncronamente en disco si se detecta una amenaza."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO security_alerts (packet_data, model_diagnosis) VALUES (?, ?)", 
            (packet, diagnosis)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[!] Error de persistencia en SQLite: {e}")

def packet_handler(pkt):
    """Productor: Intercepta tráfico crudo y lo encola filtrando ruido de protocolos."""
    try:
        if pkt.haslayer(IP):
            current_ips = f"{pkt[IP].src} -> {pkt[IP].dst}"
            if "203.0.113.50" in current_ips:
                print(f"[DEBUG] ¡VISTO!: {pkt.summary()}")

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            
            if src_ip == "127.0.0.1" and dst_ip == "127.0.0.1":
                return

            summary = pkt.summary().upper()
            
            noise_protocols = ["NBNS", "SSDP", "MDNS", "LLMNR", "BROWSER"]
            if any(proto in summary for proto in noise_protocols):
                return
            
            if "DEST-UNREACH" in summary and ("192.168." in summary or "127.0.0.1" in summary):
                return

            if not packet_queue.full():
                packet_queue.put(pkt.summary())
    except Exception:
        pass

def analysis_worker():
    """Consumidor: Procesa la cola, consulta a la API y decide persistencia."""
    print(f"[*] Trabajador SOC iniciado. Latencia dinámica: {POLLING_INTERVAL}s")
    while True:
        try:
            packet_summary = packet_queue.get(timeout=1.0)
            payload = {"packet_summary": packet_summary}
            
            try:
                response = requests.post(API_ENDPOINT, json=payload, timeout=45)
                if response.status_code == 200:
                    data = response.json()
                    diagnosis = data.get('soc_diagnosis', '')
                    
                    if "MALICIOSO" in diagnosis.upper() or "ATAQUE" in diagnosis.upper():
                        print(f"\n[!] ALERTA CRÍTICA: Amenaza Detectada")
                        print(f"[>] PAQUETE: {packet_summary}")
                        print(f"[<] DIAGNÓSTICO: {diagnosis}")
                        log_malicious_traffic(packet_summary, diagnosis)
                        trigger_webhook(packet_summary, diagnosis)
                    else:
                        print(f"[.] Tráfico verificado: {packet_summary[:50]}... -> OK")
                else:
                    print(f"[!] Error de API (Status {response.status_code})")
            except requests.exceptions.RequestException as e:
                print(f"[!] API no disponible. ¿Está corriendo 04_soc_api_server.py?")
            
            packet_queue.task_done()
        except Empty:
            continue
        except Exception as e:
            print(f"[!] Error en el hilo de análisis: {e}")
        
        time.sleep(POLLING_INTERVAL)

def start_sniffer():
    """Configura e inicia la captura de red en la interfaz Loopback."""
    print(f"[*] Enlazando sensor a interfaz: {LOOPBACK_IFACE}")
    try:
        conf.sniff_promisc = True
        sniff(iface=LOOPBACK_IFACE, prn=packet_handler, filter="ip", store=False)
    except PermissionError:
        print("\n[!] ERROR: Se requieren privilegios de Administrador para capturar tráfico.")
    except Exception as e:
        print(f"\n[!] Error al iniciar el sniffer: {e}")

if __name__ == "__main__":
    init_database()
    
    worker = Thread(target=analysis_worker, daemon=True)
    worker.start()
    
    try:
        start_sniffer()
    except KeyboardInterrupt:
        print("\n[*] Sonda SOC detenida por el usuario.")

