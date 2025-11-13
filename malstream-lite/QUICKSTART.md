# Malstream-Lite - Quick Start Guide

Guida rapida per iniziare a usare Malstream-Lite in 5 minuti!

---

## 🚀 Installazione Rapida

### Opzione 1: Script automatico (Linux/Mac)

```bash
cd malstream-lite
chmod +x run.sh
./run.sh
```

### Opzione 2: Manuale

```bash
# 1. Crea virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# oppure: venv\Scripts\activate  # Windows

# 2. Installa dipendenze
pip install -r requirements.txt

# 3. Avvia l'app
python app.py
```

Apri il browser su: **http://localhost:5000**

---

## 📝 Primo Utilizzo

### 1. Carica un file

1. Vai su http://localhost:5000/upload
2. Seleziona un file (es: un .exe, .dll, o qualsiasi file)
3. Clicca "Carica e Scansiona"
4. Visualizza i risultati!

### 2. Visualizza le regole Yara

- Vai su http://localhost:5000/rules
- Vedrai le regole di esempio pre-caricate

### 3. Crea una nuova regola

```bash
curl -X POST http://localhost:5000/api/rules \
  -H "Content-Type: application/json" \
  -d '{
    "name": "TestRule",
    "content": "rule TestRule { strings: $s = \"test\" condition: $s }",
    "category": "test"
  }'
```

### 4. Visualizza statistiche

- Dashboard: http://localhost:5000/
- API stats: http://localhost:5000/api/stats

---

## 🔧 Configurazione Opzionale

### Task Asincroni (se hai Redis)

Terminal 1:
```bash
redis-server
```

Terminal 2:
```bash
python -m tasks.worker
```

Terminal 3:
```bash
python app.py
```

---

## 📚 Esempi API

### Lista sample
```bash
curl http://localhost:5000/api/samples
```

### Dettagli sample
```bash
curl http://localhost:5000/api/samples/1
```

### Lista regole
```bash
curl http://localhost:5000/api/rules
```

### Importa regola da file
```bash
curl -X POST http://localhost:5000/api/rules/import \
  -F "file=@mia_regola.yar"
```

---

## ❓ Problemi Comuni

### Errore: "No module named 'yara'"

```bash
pip install yara-python
```

### Errore: "No module named 'pefile'"

```bash
pip install pefile
```

### Porta 5000 già in uso

Modifica il file `.env`:
```
PORT=8000
```

---

## 📖 Prossimi Passi

1. Leggi il [README.md](README.md) completo per tutte le feature
2. Esplora le API REST
3. Crea regole Yara personalizzate
4. Prova il connettore MalwareBazaar

---

Buon divertimento con Malstream-Lite! 🎉
