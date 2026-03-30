import os
import gc
import torch
import chromadb
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from peft import PeftModel

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["CUDA_VISIBLE_DEVICES"] = "0"

ml_models = {}

class PacketRequest(BaseModel):
    packet_summary: str

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Gestor de ciclo de vida para precarga de tensores en VRAM."""
    print("[INIT] Conectando a Base de Datos Vectorial RAG (ChromaDB)...")
    try:
        chroma_client = chromadb.PersistentClient(path="./mitre_db")
        ml_models["rag_collection"] = chroma_client.get_or_create_collection(name="mitre_attack")
    except Exception as e:
        print(f"[!] Advertencia: Error en ChromaDB. ¿Ejecutaste 08_mitre_ingestor.py? Error: {e}")
        ml_models["rag_collection"] = None

    print("[INIT] Asignando tensores a VRAM (Mistral-7B + QLoRA)...")
    base_model_id = "mistralai/Mistral-7B-Instruct-v0.2"
    adapter_path = "./cybersec_llm_v2/final_adapter"

    if not os.path.exists(adapter_path):
        print(f"[!] Error: No se localizó el adaptador en {adapter_path}")
        raise FileNotFoundError(f"Adaptador LoRA no encontrado en {adapter_path}")

    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_use_double_quant=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16
    )

    try:
        base_model = AutoModelForCausalLM.from_pretrained(
            base_model_id,
            quantization_config=bnb_config,
            device_map={"": 0},
            trust_remote_code=True
        )

        ml_models["model"] = PeftModel.from_pretrained(base_model, adapter_path)
        ml_models["tokenizer"] = AutoTokenizer.from_pretrained(adapter_path)
        print("[INIT] Motor SOC (con capacidades RAG) operativo en VRAM.")
    except Exception as e:
        print(f"[!] ERROR FATAL al cargar el modelo: {e}")
        raise e

    yield
    print("[SHUTDOWN] Liberando recursos de GPU...")
    ml_models.clear()
    gc.collect()
    torch.cuda.empty_cache()

app = FastAPI(lifespan=lifespan, title="SOC LLM Enterprise API - Brain Core")

@app.get("/health")
async def health_check():
    """Endpoint de estado para monitoreo."""
    status = "ready" if "model" in ml_models else "loading"
    return {"status": status, "rag_active": ml_models.get("rag_collection") is not None}

@app.post("/api/v1/analyze")
async def analyze_endpoint(request: PacketRequest):
    """Analiza un paquete de red utilizando el LLM fine-tuneado y RAG."""
    if not request.packet_summary:
        raise HTTPException(status_code=400, detail="El payload packet_summary está vacío.")

    if "model" not in ml_models:
        raise HTTPException(status_code=503, detail="El modelo aún se está cargando en VRAM.")

    model = ml_models["model"]
    tokenizer = ml_models["tokenizer"]
    rag_collection = ml_models.get("rag_collection")
    rag_context = ""
    if rag_collection:
        try:
            results = rag_collection.query(
                query_texts=[request.packet_summary],
                n_results=1
            )
            if results['documents'] and len(results['documents'][0]) > 0:
                mitre_id = results['metadatas'][0][0]['id']
                mitre_name = results['metadatas'][0][0]['name']
                mitre_desc = results['documents'][0][0]
                rag_context = f"\nReferencia MITRE ATT&CK ({mitre_id} - {mitre_name}): {mitre_desc}"
        except Exception as e:
            print(f"[!] Error en consulta RAG. Intentando reconectar... {e}")
            try:
                chroma_client = chromadb.PersistentClient(path="./mitre_db")
                ml_models["rag_collection"] = chroma_client.get_collection(name="mitre_attack")
                rag_collection = ml_models["rag_collection"]
            except:
                ml_models["rag_collection"] = None

    system_instruction = (
        "Eres un analista senior de SOC y Respuesta a Incidentes (IR). "
        "Tu tarea es analizar el tráfico de red, identificar ataques y proponer mitigaciones técnicas. "
        "Usa el contexto de MITRE ATT&CK proporcionado si es relevante."
    )
    
    formatted_prompt = (
        f"<s>[INST] {system_instruction}\n\n"
        f"TRAFICO A ANALIZAR:\n{request.packet_summary}\n\n"
        f"CONTEXTO TACTICO (RAG):{rag_context}\n\n"
        "RESPONDE SIGUIENDO ESTA ESTRUCTURA:\n"
        "1. ESTADO: (MALICIOSO / NORMAL)\n"
        "2. ANALISIS: (Breve explicación técnica)\n"
        "3. TTP MITRE: (ID y Nombre de la técnica)\n"
        "4. REMEDIACION: (Pasos técnicos para mitigar este ataque)\n"
        "[/INST]"
    )
    
    inputs = tokenizer(formatted_prompt, return_tensors="pt").to("cuda")

    with torch.no_grad():
        outputs = model.generate(
            **inputs,
            max_new_tokens=350,
            temperature=0.1,
            top_p=0.9,
            repetition_penalty=1.15,
            do_sample=True,
            eos_token_id=tokenizer.eos_token_id,
            pad_token_id=tokenizer.eos_token_id
        )
    
    response_text = tokenizer.decode(outputs[0], skip_special_tokens=True)
    diagnosis = response_text.split("[/INST]")[-1].strip()

    return {
        "status": "success",
        "input_packet": request.packet_summary,
        "rag_context_used": bool(rag_context),
        "soc_diagnosis": diagnosis
    }
