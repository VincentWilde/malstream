"""
Malstream-Lite Configuration
Configurazione centralizzata per l'applicazione
"""
import os
from pathlib import Path

# Directory base del progetto
BASE_DIR = Path(__file__).parent.absolute()

class Config:
    """Configurazione principale dell'applicazione"""

    # Flask
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    DEBUG = os.environ.get('DEBUG', 'True').lower() == 'true'
    HOST = os.environ.get('HOST', '0.0.0.0')
    PORT = int(os.environ.get('PORT', 5000))

    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL',
        f'sqlite:///{BASE_DIR}/malstream.db'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Cartelle
    UPLOAD_FOLDER = BASE_DIR / 'uploads'
    SAMPLES_FOLDER = BASE_DIR / 'samples'
    RULES_FOLDER = BASE_DIR / 'rules'

    # Limiti Upload
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB
    ALLOWED_EXTENSIONS = {'exe', 'dll', 'bin', 'elf', 'apk', 'zip', 'rar', '7z',
                          'pdf', 'doc', 'docx', 'xls', 'xlsx', 'js', 'vbs', 'ps1'}

    # Scanner Yara
    YARA_DEFAULT_TIMEOUT = 60  # secondi
    YARA_MAX_STRINGS_PER_MATCH = 10

    # Redis (per RQ - Fase 4)
    REDIS_URL = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')

    # VirusTotal API (opzionale - Fase 3)
    VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY', '')

    # MalwareBazaar (Fase 5)
    MALWARE_BAZAAR_API = 'https://mb-api.abuse.ch/api/v1/'
    MALWARE_BAZAAR_SYNC_INTERVAL = 3600  # secondi (1 ora)

    @staticmethod
    def init_app(app):
        """Inizializza le cartelle necessarie"""
        for folder in [Config.UPLOAD_FOLDER, Config.SAMPLES_FOLDER, Config.RULES_FOLDER]:
            folder.mkdir(parents=True, exist_ok=True)


class DevelopmentConfig(Config):
    """Configurazione per sviluppo"""
    DEBUG = True


class ProductionConfig(Config):
    """Configurazione per produzione"""
    DEBUG = False
    # In produzione, assicurarsi di impostare SECRET_KEY come variabile d'ambiente


# Configurazioni disponibili
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
