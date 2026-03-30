# 🛡️ SOC AI Enterprise: GenAI-Powered IDS/IPS with RAG

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-LLM_FineTuning-EE4C2C)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B)
![ChromaDB](https://img.shields.io/badge/ChromaDB-Vector_DB-4F46E5)

SOC AI Enterprise is an advanced, end-to-end autonomous Security Operations Center (SOC) architecture. It leverages a fine-tuned Large Language Model (Mistral-7B via QLoRA) integrated with a RAG (Retrieval-Augmented Generation) system based on the MITRE ATT&CK framework to detect, analyze, and actively mitigate network threats in real-time.

## Architecture & Workflow

This project is divided into an 8-stage pipeline, simulating a real-world enterprise security environment:

1. **Data Engineering (`01`, `02`):** Generates synthetic malicious network traffic (PCAPs) using Scapy (Teardrop, Cobalt Strike, SQLi) and builds an instruction-tuning dataset (JSONL) using Deep Packet Inspection (DPI).
2. **LLM Fine-Tuning (`03`):** Fine-tunes `Mistral-7B-Instruct-v0.2` using 4-bit quantization (QLoRA) to specialize the model in network traffic analysis and cybersecurity diagnosis.
3. **Tactical Brain / RAG (`04`):** Ingests MITRE ATT&CK tactics, techniques, and mitigations into a ChromaDB vector database.
4. **AI Inference Server (`05`):** A FastAPI server that acts as the core engine. It receives network packets, retrieves context from ChromaDB (RAG), and prompts the fine-tuned LLM to return structured forensic analysis.
5. **Real-time Sensor & Alarms (`06`):** An asynchronous Scapy-based network sniffer (IDS) that monitors traffic, queries the AI server, logs threats into an SQLite database, and triggers Discord webhooks.
6. **Active Defense IPS (`07`):** An Intrusion Prevention System (IPS) that autonomously monitors the alert database and dynamically injects Windows Firewall rules (`netsh`) to isolate malicious IPs.
7. **SOC Command Center (`08`):** A dark-themed Streamlit dashboard providing real-time metrics, threat intelligence, and a wall-of-sheep for hostile IPs.

## Key Features

- **Autonomous Threat Hunting:** Moving beyond signature-based detection by using a specialized LLM for heuristic network analysis.
- **RAG for Cybersec:** Hallucination mitigation by grounding LLM responses with the official MITRE ATT&CK framework.
- **Active Mitigation:** Closes the loop from detection to remediation with automated firewall orchestration.
- **Asynchronous Pipeline:** Decoupled architecture using Queues and Threads to prevent network bottlenecking during LLM inference.

## Installation & Usage

### Prerequisites
- Windows OS (for `netsh` firewall rules and Npcap loopback capture).
- Npcap installed.
- CUDA-compatible GPU (NVIDIA) with at least 8GB-12GB VRAM for 4-bit LLM inference.

### Step-by-Step Execution

1. **Clone the repository and install dependencies:**
   ```bash
   git clone https://github.com/TitoReynaldo/GenAI-Powered-IDS-IPS-with-RAG.git
   cd GenAI-Powered-IDS-IPS-with-RAG
   pip install -r requirements.txt
   ```

2. **Prepare the Data and Model:**
   ```bash
   python 01_pcap_generator.py      # Generate synthetic traffic
   python 02_dataset_builder.py     # Create training dataset
   python 03_model_finetuner.py     # Train the LoRA adapter (Takes time!)
   python 04_mitre_ingestor.py      # Build the ChromaDB RAG vector store
   ```

3. **Launch the SOC Infrastructure (in separate terminals):**
   ```bash
   python 05_soc_api_server.py      # Terminal 1: Start the AI Brain (FastAPI)
   python 08_soc_dashboard.py       # Terminal 2: Start the UI (Streamlit run)
   python 07_active_ips.py          # Terminal 3: Start the automated Firewall (Needs Admin rights)
   python 06_ids_sensor.py          # Terminal 4: Start the Network Sniffer (Needs Admin rights)
   ```

## Disclaimer
This project was created for **educational and portfolio purposes only**. The automated IPS functionality modifies system firewalls. Run this strictly in isolated virtual machines or controlled lab environments. The author is not responsible for any network disruptions caused by deploying this code.

---
## Autor
Tito Reynaldo Arana Salazar - 2026

