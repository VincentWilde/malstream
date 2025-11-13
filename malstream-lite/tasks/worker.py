"""
Malstream-Lite Worker Tasks
Task asincroni per scansione e analisi (FASE 4)
"""
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict

from rq import Queue, Worker, Connection
from redis import Redis

# Configurazione logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def scan_sample_async(sample_id: int, file_path: str, rules_folder: str, db_uri: str) -> Dict:
    """
    Task asincrono per scansionare un sample con Yara

    Args:
        sample_id: ID del sample nel database
        file_path: Path del file da scansionare
        rules_folder: Cartella con le regole Yara
        db_uri: URI del database SQLAlchemy

    Returns:
        Dizionario con i risultati della scansione
    """
    from scanner.yara_scanner import YaraScanner
    from scanner.hash_analyzer import HashAnalyzer

    logger.info(f"Inizio scansione asincrona sample_id={sample_id}")

    try:
        # Inizializza lo scanner
        scanner = YaraScanner(Path(rules_folder), timeout=60)

        # Scansiona il file
        matches = scanner.scan_file(Path(file_path))

        # Analisi hash (se non già fatto)
        hashes = HashAnalyzer.calculate_hashes(Path(file_path))

        # Aggiorna il database
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from models import Sample, Match

        engine = create_engine(db_uri)
        Session = sessionmaker(bind=engine)
        session = Session()

        sample = session.query(Sample).get(sample_id)
        if sample:
            # Salva i match
            for match in matches:
                match_record = Match(
                    sample_id=sample_id,
                    rule_id=None,
                    rule_name=match['rule'],
                    matched_strings=json.dumps(match['strings'])
                )
                session.add(match_record)

            # Aggiorna status
            sample.status = 'completed'
            sample.scanned_at = datetime.utcnow()
            session.commit()

        session.close()

        logger.info(f"Scansione completata: {len(matches)} match per sample_id={sample_id}")

        return {
            'sample_id': sample_id,
            'matches': len(matches),
            'status': 'completed',
            'hashes': hashes
        }

    except Exception as e:
        logger.error(f"Errore scansione sample_id={sample_id}: {e}")

        # Aggiorna il database con l'errore
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from models import Sample

        engine = create_engine(db_uri)
        Session = sessionmaker(bind=engine)
        session = Session()

        sample = session.query(Sample).get(sample_id)
        if sample:
            sample.status = 'error'
            sample.error_message = str(e)
            session.commit()

        session.close()

        return {
            'sample_id': sample_id,
            'status': 'error',
            'error': str(e)
        }


def run_worker(redis_url: str = 'redis://localhost:6379/0'):
    """
    Avvia un worker RQ

    Args:
        redis_url: URL del server Redis

    Usage:
        python -m tasks.worker
    """
    redis_conn = Redis.from_url(redis_url)

    with Connection(redis_conn):
        worker = Worker(['default'], connection=redis_conn)
        logger.info("Worker RQ avviato. In attesa di task...")
        worker.work()


if __name__ == '__main__':
    import os
    redis_url = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')
    run_worker(redis_url)
