import sqlite3
import pandas as pd
import streamlit as st
import re

st.set_page_config(page_title="SOC AI Enterprise Dashboard", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .main { background-color: #0e1117; }
    .stMetric { background-color: #1f2937; padding: 15px; border-radius: 10px; border: 1px solid #3b82f6; }
    .malicious-card { background-color: #450a0a; border: 1px solid #ef4444; padding: 20px; border-radius: 10px; margin-bottom: 10px; }
    </style>
""", unsafe_allow_html=True)

DB_PATH = "soc_alerts.db"

def fetch_data():
    try:
        conn = sqlite3.connect(DB_PATH)
        df = pd.read_sql_query("SELECT * FROM security_alerts ORDER BY id DESC", conn)
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()

def parse_diagnosis(text):
    """Extrae las secciones del reporte estructurado del LLM."""
    res = {"Estado": "Desconocido", "TTP": "N/A", "Remediacion": "N/A"}
    try:
        estado = re.search(r"ESTADO:\s*(.*)", text, re.IGNORECASE)
        ttp = re.search(r"TTP MITRE:\s*(.*)", text, re.IGNORECASE)
        remediacion = re.search(r"REMEDIACION:\s*(.*)", text, re.IGNORECASE | re.DOTALL)
        
        if estado: res["Estado"] = estado.group(1).strip()
        if ttp: res["TTP"] = ttp.group(1).strip()
        if remediacion: res["Remediacion"] = remediacion.group(1).strip()
    except:
        pass
    return res

st.title("SOC AI Enterprise - Command Center")
st.caption("Arquitectura GenAI-SOC v2.0 | IA: Mistral-7B QLoRA | Engine: RAG MITRE ATT&CK")

df = fetch_data()

if df.empty:
    st.info("Esperando telemetría inicial...")
else:

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Alertas", len(df))
    with col2:
        malicious_count = len(df[df['model_diagnosis'].str.contains("MALICIOSO", case=False)])
        st.metric("Amenazas Detectadas", malicious_count, delta_color="inverse")
    with col3:
        ips = df['packet_data'].str.extract(r'(\d{1,3}(?:\.\d{1,3}){3})')[0].unique()
        st.metric("IPs Hostiles", len([ip for ip in ips if ip != "127.0.0.1"]))
    with col4:
        st.metric("Salud IA", "OPERATIVA", delta="GPU Active")

    tab1, tab2 = st.tabs(["Últimas Amenazas", "Historial Completo"])

    with tab1:
        st.subheader("Monitoreo en Tiempo Real (Top 5)")
        for i in range(min(5, len(df))):
            row = df.iloc[i]
            parsed = parse_diagnosis(row['model_diagnosis'])
            
            with st.container():
                st.markdown(f"""
                <div class="malicious-card">
                    <h3 style='color: #ef4444;'>ALERTA #{row['id']} - {parsed['Estado']}</h3>
                    <p><b>Timestamp:</b> {row['timestamp']}</p>
                    <p><b>Vector:</b> <code>{row['packet_data']}</code></p>
                    <hr>
                    <p><b>TTP MITRE:</b> {parsed['TTP']}</p>
                    <p><b>PLAN DE REMEDIACIÓN:</b><br>{parsed['Remediacion']}</p>
                </div>
                """, unsafe_allow_html=True)

    with tab2:
        st.subheader("Explorador de Datos Forenses")
        st.dataframe(df, use_container_width=True, height=500)

st.empty()
import time
time.sleep(10)
st.rerun()
