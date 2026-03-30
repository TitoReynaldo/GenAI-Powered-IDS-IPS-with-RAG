import chromadb
import os

MITRE_KNOWLEDGE = [
    {
        "id": "T1498",
        "name": "Network Denial of Service",
        "description": "Ataques DoS para degradar la disponibilidad. Ejemplo: Teardrop (fragmentación superpuesta).",
        "mitigation": "1. Habilitar inspección de fragmentos en el Firewall. 2. Implementar límites de tasa (Rate Limiting) por IP de origen. 3. Configurar 'TCP Intercept' en el router/firewall."
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "description": "Uso de protocolos como HTTP/DNS para C2. Ejemplo: Cobalt Strike Beaconing.",
        "mitigation": "1. Implementar inspección SSL/TLS (Deep Packet Inspection). 2. Bloquear dominios de reciente creación. 3. Analizar anomalías en el tamaño y periodicidad de los payloads HTTP."
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "description": "Explotación de aplicaciones expuestas. Ejemplo: SQL Injection (SQLi).",
        "mitigation": "1. Implementar WAF (Web Application Firewall). 2. Utilizar consultas parametrizadas (Prepared Statements). 3. Sanitizar todas las entradas de usuario en Capa 7."
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "description": "Búsqueda activa de puertos (Reconocimiento). Ejemplo: TCP SYN Scan.",
        "mitigation": "1. Bloquear escaneos mediante IDS/IPS activo. 2. Deshabilitar servicios no utilizados. 3. Implementar 'Port Knocking' o VPN para acceso a servicios críticos."
    },
    {
        "id": "T1567",
        "name": "Exfiltration Over Web Service",
        "description": "Exfiltración vía servicios web legítimos.",
        "mitigation": "1. Monitorizar picos inusuales de tráfico de salida (egress). 2. Implementar DLP (Data Loss Prevention) a nivel de red. 3. Limitar el acceso a sitios de almacenamiento en la nube no corporativos."
    },
    {
        "id": "T1082",
        "name": "System Information Discovery",
        "description": "Enumeración de hosts y SO para movimiento lateral.",
        "mitigation": "1. Restringir el tráfico ICMP interno. 2. Deshabilitar respuestas detalladas de servicios (banners). 3. Segmentar la red para limitar la visibilidad entre VLANs."
    }
]

def build_vector_db():
    db_path = "./mitre_db"
    print(f"[*] Actualizando Cerebro Táctico en: {db_path}")
    
    client = chromadb.PersistentClient(path=db_path)
    collection_name = "mitre_attack"
    
    try:
        client.delete_collection(name=collection_name)
    except Exception:
        pass
        
    collection = client.create_collection(
        name=collection_name,
        metadata={"hnsw:space": "cosine"}
    )
    
    documents = []
    metadatas = []
    ids = []
    
    for ttp in MITRE_KNOWLEDGE:
        doc_content = f"Táctica: {ttp['name']}. Descripción: {ttp['description']}. MITIGACIÓN RECOMENDADA: {ttp['mitigation']}"
        documents.append(doc_content)
        metadatas.append({"id": ttp["id"], "name": ttp["name"]})
        ids.append(ttp["id"])
        
    collection.add(documents=documents, metadatas=metadatas, ids=ids)
    print(f"[+] Re-Ingesta completada. {len(documents)} TTPs con planes de mitigación listos.")

if __name__ == "__main__":
    build_vector_db()
