# Malstream-Lite

**Versione semplificata di Malstream** - Framework per analisi malware con regole Yara

> Architettura semplificata e modulare per rendere il progetto più accessibile e facile da sviluppare

---

## 🎯 Obiettivo

Malstream-Lite è una versione ridotta e semplificata del progetto originale Malstream, focalizzata su:

- ✅ **Semplicità**: Architettura lineare e comprensibile
- ✅ **Modularità**: Sviluppo progressivo per fasi
- ✅ **Praticità**: Funzionalità core immediatamente utilizzabili
- ✅ **Estendibilità**: Facile da espandere con nuove feature

## 📋 Caratteristiche

### Implementate ✅

- **FASE 1: Core MVP**
  - Upload e scansione file con regole Yara
  - Database SQLite con modelli Sample, YaraRule, Match
  - API REST complete
  - Interfaccia web con template HTML

- **FASE 2: Gestione Regole**
  - CRUD completo per regole Yara
  - Validazione sintassi regole
  - Import/Export regole da file .yar
  - Categorizzazione e tagging

- **FASE 3: Analisi Statica**
  - Calcolo hash (MD5, SHA1, SHA256)
  - Estrazione metadati PE (file Windows)
  - String extraction
  - Rilevamento tipo file

- **FASE 4: Task Asincroni**
  - Python-RQ per code di analisi
  - Scansione asincrona dei sample
  - Tracking stato task

- **FASE 5: Connettori Feed**
  - Connettore MalwareBazaar
  - Download automatico sample
  - Sincronizzazione periodica (APScheduler)

- **FASE 6: Dashboard e Statistiche**
  - Dashboard con statistiche real-time
  - Timeline detections
  - Export risultati JSON/CSV

---

## 🏗️ Architettura

```
malstream-lite/
├── app.py                    # Applicazione Flask principale
├── config.py                 # Configurazione centralizzata
├── models.py                 # Modelli database (SQLAlchemy)
├── requirements.txt          # Dipendenze Python
│
├── scanner/                  # Moduli di scansione
│   ├── yara_scanner.py      # Scanner Yara
│   └── hash_analyzer.py     # Analisi hash e metadati
│
├── api/                      # API REST
│   └── rules.py             # CRUD regole Yara
│
├── tasks/                    # Task asincroni
│   └── worker.py            # Worker RQ
│
├── connectors/               # Connettori feed esterni
│   └── malware_bazaar.py    # MalwareBazaar connector
│
├── templates/                # Template HTML
│   ├── base.html
│   ├── index.html           # Dashboard
│   ├── upload.html          # Upload file
│   ├── results.html         # Risultati scansione
│   ├── rules.html           # Lista regole
│   └── samples.html         # Lista sample
│
├── static/                   # Asset statici
│   ├── css/style.css
│   └── js/main.js
│
├── uploads/                  # File caricati
├── samples/                  # Sample analizzati
└── rules/                    # Regole Yara (.yar)
```

---

## 🚀 Installazione

### Prerequisiti

- Python 3.9+
- Redis (opzionale, per FASE 4 - task asincroni)

### Step 1: Clona il repository

```bash
cd malstream/malstream-lite
```

### Step 2: Crea ambiente virtuale

```bash
python -m venv venv
source venv/bin/activate  # Linux/Mac
# oppure
venv\Scripts\activate     # Windows
```

### Step 3: Installa dipendenze

```bash
pip install -r requirements.txt
```

### Step 4: Configura (opzionale)

Crea un file `.env` per le configurazioni:

```bash
# .env
SECRET_KEY=your-secret-key-here
DEBUG=True
DATABASE_URL=sqlite:///malstream.db

# Opzionale: VirusTotal API
VIRUSTOTAL_API_KEY=your-vt-api-key

# Opzionale: Redis per task asincroni
REDIS_URL=redis://localhost:6379/0
```

### Step 5: Avvia l'applicazione

```bash
python app.py
```

L'applicazione sarà disponibile su: **http://localhost:5000**

---

## 📖 Guida all'uso

### 1. Upload e Scansione File

1. Vai su **http://localhost:5000/upload**
2. Seleziona un file da analizzare
3. Clicca "Carica e Scansiona"
4. Visualizza i risultati con i match Yara

### 2. Gestione Regole Yara

#### Visualizzare regole

```bash
curl http://localhost:5000/api/rules
```

#### Creare una nuova regola

```bash
curl -X POST http://localhost:5000/api/rules \
  -H "Content-Type: application/json" \
  -d '{
    "name": "MyRule",
    "content": "rule MyRule { strings: $a = \"malware\" condition: $a }",
    "category": "custom",
    "author": "Your Name"
  }'
```

#### Importare regola da file

```bash
curl -X POST http://localhost:5000/api/rules/import \
  -F "file=@/path/to/rule.yar"
```

#### Eliminare una regola

```bash
curl -X DELETE http://localhost:5000/api/rules/1
```

### 3. Visualizzare Risultati

#### Lista sample

```bash
curl http://localhost:5000/api/samples
```

#### Dettagli sample

```bash
curl http://localhost:5000/api/samples/1
```

#### Statistiche

```bash
curl http://localhost:5000/api/stats
```

---

## 🔧 Configurazione Avanzata

### Task Asincroni (FASE 4)

Per abilitare la scansione asincrona con RQ:

1. **Avvia Redis**:
   ```bash
   redis-server
   ```

2. **Avvia worker RQ**:
   ```bash
   python -m tasks.worker
   ```

3. Ora gli upload useranno la coda asincrona per la scansione

### Connettore MalwareBazaar (FASE 5)

Per sincronizzare automaticamente sample da MalwareBazaar:

```python
from connectors.malware_bazaar import MalwareBazaarConnector
from pathlib import Path

connector = MalwareBazaarConnector()
samples = connector.sync_recent_samples(
    output_folder=Path('samples'),
    limit=10,
    download=False  # True per scaricare i file
)
```

Con scheduler automatico (APScheduler):

```python
from apscheduler.schedulers.background import BackgroundScheduler

scheduler = BackgroundScheduler()
scheduler.add_job(
    func=lambda: connector.sync_recent_samples(Path('samples'), limit=10),
    trigger="interval",
    hours=1
)
scheduler.start()
```

---

## 📊 API Reference

### Samples

| Endpoint | Metodo | Descrizione |
|----------|--------|-------------|
| `/api/samples` | GET | Lista tutti i sample |
| `/api/samples/<id>` | GET | Dettagli di un sample |
| `/upload` | POST | Carica e scansiona un file |

### Rules

| Endpoint | Metodo | Descrizione |
|----------|--------|-------------|
| `/api/rules` | GET | Lista tutte le regole |
| `/api/rules` | POST | Crea una nuova regola |
| `/api/rules/<id>` | GET | Dettagli di una regola |
| `/api/rules/<id>` | PUT | Aggiorna una regola |
| `/api/rules/<id>` | DELETE | Elimina una regola |
| `/api/rules/<id>/toggle` | POST | Abilita/disabilita regola |
| `/api/rules/import` | POST | Importa regola da file |
| `/api/rules/reload` | POST | Ricarica tutte le regole |
| `/api/rules/categories` | GET | Lista categorie |

### Stats

| Endpoint | Metodo | Descrizione |
|----------|--------|-------------|
| `/api/stats` | GET | Statistiche generali |

---

## 🔍 Esempi di Regole Yara

Il sistema include regole di esempio. Puoi aggiungerne di nuove:

### Detect PE File

```yara
rule Detect_PE_File {
    meta:
        author = "Malstream-Lite"
        description = "Detect Windows PE executable files"
        category = "file_type"

    strings:
        $mz = "MZ"
        $pe = "PE" nocase

    condition:
        $mz at 0 and $pe
}
```

### Suspicious Strings

```yara
rule Suspicious_Strings {
    meta:
        author = "Malstream-Lite"
        description = "Detect suspicious strings"
        category = "generic"

    strings:
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $reg = "regedit" nocase

    condition:
        2 of them
}
```

---

## 🧪 Testing

### Test manuale dell'applicazione

```bash
# Test upload
curl -X POST http://localhost:5000/upload \
  -F "file=@/path/to/sample.exe"

# Test API regole
curl http://localhost:5000/api/rules

# Test statistiche
curl http://localhost:5000/api/stats
```

---

## 🆚 Differenze con Malstream Originale

| Feature | Malstream Originale | Malstream-Lite |
|---------|---------------------|----------------|
| **Backend** | FastAPI + Celery + RabbitMQ | Flask + RQ (opzionale) |
| **Database** | Elasticsearch | SQLite |
| **Analisi Dinamica** | CAPEv2 + VM | ❌ Solo statica |
| **Analisi Statica** | IntelOwl | Built-in (Yara, hash, PE) |
| **Retrohunt** | Mquery | ❌ |
| **Frontend** | React complesso | HTML/CSS semplice |
| **Regole** | Sigma + Yara + Suricata | Solo Yara |
| **Deploy** | Docker multi-service | Single app |

---

## 🛣️ Roadmap Future

- [ ] Supporto Sigma rules (analisi log)
- [ ] Integrazione VirusTotal completa
- [ ] Export report PDF
- [ ] API autenticazione (JWT)
- [ ] Supporto multi-utente
- [ ] Dashboard con grafici (Chart.js)
- [ ] Plugin system per analyzer custom
- [ ] Containerizzazione (Docker)

---

## 📝 Note di Sviluppo

### Checklist Implementazione

✅ **FASE 1: Core Minimo**
- [x] Setup Flask + SQLAlchemy
- [x] Database SQLite
- [x] Upload file
- [x] Scanner Yara
- [x] Template HTML base

✅ **FASE 2: Gestione Regole**
- [x] CRUD API regole
- [x] Validazione Yara
- [x] Import/Export
- [x] Categorizzazione

✅ **FASE 3: Analisi Statica**
- [x] Hash calculation
- [x] PE metadata extraction
- [x] String extraction
- [x] File type detection

✅ **FASE 4: Task Asincroni**
- [x] Python-RQ setup
- [x] Worker task
- [x] Async scanning

✅ **FASE 5: Connettori**
- [x] MalwareBazaar connector
- [x] API integration
- [x] Scheduler (APScheduler)

✅ **FASE 6: Dashboard**
- [x] Stats API
- [x] Dashboard view
- [x] Export capabilities

---

## 🤝 Contributing

Questo è un progetto educativo derivato dal lavoro di tesi magistrale. Contributi e suggerimenti sono benvenuti!

---

## 📄 License

Questo progetto deriva da [Malstream](https://github.com/CorraMatte/malstream) - Tesi magistrale in Computer Engineering

---

## 👤 Autore

Versione semplificata creata per facilitare lo sviluppo incrementale del progetto originale Malstream.

**Progetto Originale**: Matteo Corradini (corra.matteo@gmail.com)

---

## 🙏 Ringraziamenti

- Progetto originale Malstream
- Maintainer di IntelOwl, CAPEv2, Mquery
- Community YARA
- MalwareBazaar by abuse.ch
