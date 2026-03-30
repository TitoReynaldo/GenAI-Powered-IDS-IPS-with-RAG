import os
import gc
import torch
from datasets import load_dataset
from transformers import (
    AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, 
    TrainingArguments, Trainer, DataCollatorForLanguageModeling
)
from peft import prepare_model_for_kbit_training, LoraConfig, get_peft_model

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["CUDA_VISIBLE_DEVICES"] = "0"

def enforce_memory_cleanup():
    gc.collect()
    torch.cuda.empty_cache()

def execute_advanced_training(jsonl_path: str):
    model_id = "mistralai/Mistral-7B-Instruct-v0.2"
    
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_use_double_quant=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16
    )
    
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    model = AutoModelForCausalLM.from_pretrained(
        model_id, quantization_config=bnb_config, device_map={"": 0}
    )
    
    model.gradient_checkpointing_enable()
    model = prepare_model_for_kbit_training(model)
    
    lora_config = LoraConfig(
        r=32, 
        lora_alpha=64,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM"
    )
    model = get_peft_model(model, lora_config)

    raw_dataset = load_dataset('json', data_files=jsonl_path)['train']
    
    def tokenize_function(examples):
        return tokenizer(examples["text"], padding="max_length", truncation=True, max_length=512)
        
    tokenized_dataset = raw_dataset.map(tokenize_function, batched=True)
    
    training_args = TrainingArguments(
        output_dir="./cybersec_llm_v2",
        per_device_train_batch_size=1,        
        gradient_accumulation_steps=16,       
        optim="paged_adamw_8bit",             
        logging_steps=5,
        learning_rate=1e-4,                   
        bf16=True,                            
        max_grad_norm=0.3,
        num_train_epochs=2,                   
        warmup_ratio=0.05,
        gradient_checkpointing=True,
        save_strategy="epoch",
        dataloader_pin_memory=False
    )
    
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=tokenized_dataset,
        data_collator=DataCollatorForLanguageModeling(tokenizer=tokenizer, mlm=False),
    )
    
    print("[*] Iniciando Backpropagation sobre dataset DPI...")
    trainer.train()
    
    trainer.model.save_pretrained("./cybersec_llm_v2/final_adapter")
    tokenizer.save_pretrained("./cybersec_llm_v2/final_adapter")
    print("[+] Compilación de matriz de pesos finalizada.")

if __name__ == "__main__":
    if os.path.exists("sft_advanced.jsonl"):
        execute_advanced_training("sft_advanced.jsonl")
    else:
        print("[!] Abortando. Ejecute 02_dpi_dataset_builder.py previamente.")
