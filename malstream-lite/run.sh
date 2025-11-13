#!/bin/bash
# Malstream-Lite - Script di avvio

echo "🚀 Avvio Malstream-Lite..."

# Controlla se il virtual environment esiste
if [ ! -d "venv" ]; then
    echo "📦 Creazione virtual environment..."
    python3 -m venv venv
fi

# Attiva virtual environment
echo "🔧 Attivazione virtual environment..."
source venv/bin/activate

# Installa dipendenze se necessario
if [ ! -f "venv/.installed" ]; then
    echo "📚 Installazione dipendenze..."
    pip install -r requirements.txt
    touch venv/.installed
fi

# Crea cartelle necessarie
mkdir -p uploads samples rules

# Avvia l'applicazione
echo "✅ Avvio applicazione su http://localhost:5000"
python app.py
