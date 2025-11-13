"""
Malstream-Lite - Main Application
Framework semplificato per analisi malware con regole Yara
"""
import os
import logging
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename

from config import config
from models import db, Sample, YaraRule, Match
from scanner.yara_scanner import YaraScanner, create_default_rules
from scanner.hash_analyzer import HashAnalyzer

# Configurazione logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def create_app(config_name='default'):
    """
    Factory per creare l'applicazione Flask

    Args:
        config_name: Nome della configurazione da usare

    Returns:
        Applicazione Flask configurata
    """
    app = Flask(__name__)
    app.config.from_object(config[config_name])

    # Inizializza il database
    db.init_app(app)

    # Inizializza le cartelle
    config[config_name].init_app(app)

    # Crea il database e le tabelle
    with app.app_context():
        db.create_all()
        logger.info("Database inizializzato")

        # Crea regole Yara di esempio se non esistono
        if not list(app.config['RULES_FOLDER'].glob('*.yar')):
            create_default_rules(app.config['RULES_FOLDER'])
            # Importa le regole di esempio nel database
            _import_rules_from_folder(app.config['RULES_FOLDER'])

    # Inizializza lo scanner Yara
    app.yara_scanner = YaraScanner(
        app.config['RULES_FOLDER'],
        timeout=app.config['YARA_DEFAULT_TIMEOUT']
    )

    # Registra le route
    register_routes(app)

    # Registra le API blueprint
    from api.rules import register_rules_api
    register_rules_api(app)

    return app


def _import_rules_from_folder(rules_folder: Path):
    """Importa le regole .yar dalla cartella nel database"""
    for rule_file in rules_folder.glob('*.yar'):
        try:
            content = rule_file.read_text()
            metadata = YaraScanner.extract_rule_metadata(content)

            # Controlla se la regola esiste già
            existing_rule = YaraRule.query.filter_by(name=metadata['name']).first()
            if existing_rule:
                continue

            # Crea nuova regola
            rule = YaraRule(
                name=metadata['name'],
                content=content,
                category=metadata['meta'].get('category', 'general'),
                author=metadata['meta'].get('author', 'Unknown'),
                description=metadata['meta'].get('description', ''),
                tags=','.join(metadata['tags']),
                is_valid=True,
                enabled=True
            )
            db.session.add(rule)

        except Exception as e:
            logger.error(f"Errore importazione regola da {rule_file}: {e}")

    db.session.commit()
    logger.info("Regole importate nel database")


def register_routes(app):
    """Registra tutte le route dell'applicazione"""

    @app.route('/')
    def index():
        """Homepage con statistiche"""
        stats = {
            'total_samples': Sample.query.count(),
            'total_rules': YaraRule.query.filter_by(enabled=True).count(),
            'total_matches': Match.query.count(),
            'recent_samples': Sample.query.order_by(Sample.uploaded_at.desc()).limit(10).all()
        }
        return render_template('index.html', stats=stats)

    @app.route('/upload', methods=['GET', 'POST'])
    def upload():
        """Upload e scansione di un file"""
        if request.method == 'GET':
            return render_template('upload.html')

        # POST: gestisci upload
        if 'file' not in request.files:
            return jsonify({'error': 'Nessun file caricato'}), 400

        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Nome file vuoto'}), 400

        try:
            # Salva il file
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            unique_filename = f"{timestamp}_{filename}"
            filepath = app.config['SAMPLES_FOLDER'] / unique_filename
            file.save(filepath)

            logger.info(f"File caricato: {unique_filename}")

            # Calcola hash
            hashes = HashAnalyzer.calculate_hashes(filepath)

            # Controlla se il sample esiste già
            existing_sample = Sample.query.filter_by(md5=hashes['md5']).first()
            if existing_sample:
                logger.info(f"Sample già esistente: {existing_sample.md5}")
                return jsonify({
                    'message': 'Sample già presente nel database',
                    'sample_id': existing_sample.id,
                    'redirect': f'/results/{existing_sample.id}'
                }), 200

            # Crea nuovo sample
            sample = Sample(
                filename=filename,
                md5=hashes['md5'],
                sha1=hashes['sha1'],
                sha256=hashes['sha256'],
                size=filepath.stat().st_size,
                file_type=HashAnalyzer.get_file_type(filepath),
                status='scanning',
                source='upload'
            )
            db.session.add(sample)
            db.session.commit()

            # Scansiona con Yara
            matches = app.yara_scanner.scan_file(filepath)

            # Salva i match
            for match in matches:
                import json
                match_record = Match(
                    sample_id=sample.id,
                    rule_id=None,  # TODO: cercare l'ID della regola nel DB
                    rule_name=match['rule'],
                    matched_strings=json.dumps(match['strings'])
                )
                db.session.add(match_record)

            # Aggiorna lo stato del sample
            sample.status = 'completed'
            sample.scanned_at = datetime.utcnow()
            db.session.commit()

            logger.info(f"Scansione completata: {len(matches)} match per {sample.md5}")

            return jsonify({
                'message': 'File analizzato con successo',
                'sample_id': sample.id,
                'matches': len(matches),
                'redirect': f'/results/{sample.id}'
            }), 201

        except Exception as e:
            logger.error(f"Errore durante upload/scansione: {e}")
            if 'sample' in locals():
                sample.status = 'error'
                sample.error_message = str(e)
                db.session.commit()
            return jsonify({'error': str(e)}), 500

    @app.route('/results/<int:sample_id>')
    def results(sample_id):
        """Visualizza i risultati di un sample"""
        sample = Sample.query.get_or_404(sample_id)
        matches = Match.query.filter_by(sample_id=sample_id).all()
        return render_template('results.html', sample=sample, matches=matches)

    @app.route('/rules', methods=['GET'])
    def rules_list():
        """Lista delle regole Yara"""
        rules = YaraRule.query.all()
        return render_template('rules.html', rules=rules)

    @app.route('/samples', methods=['GET'])
    def samples_list():
        """Lista dei sample analizzati"""
        page = request.args.get('page', 1, type=int)
        per_page = 50
        pagination = Sample.query.order_by(Sample.uploaded_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        return render_template('samples.html', samples=pagination.items, pagination=pagination)

    # API JSON
    @app.route('/api/samples', methods=['GET'])
    def api_samples():
        """API: Lista sample"""
        samples = Sample.query.order_by(Sample.uploaded_at.desc()).limit(100).all()
        return jsonify([s.to_dict() for s in samples])

    @app.route('/api/samples/<int:sample_id>', methods=['GET'])
    def api_sample(sample_id):
        """API: Dettagli sample"""
        sample = Sample.query.get_or_404(sample_id)
        matches = Match.query.filter_by(sample_id=sample_id).all()

        result = sample.to_dict()
        result['matches'] = [m.to_dict() for m in matches]

        return jsonify(result)

    @app.route('/api/rules', methods=['GET'])
    def api_rules():
        """API: Lista regole"""
        rules = YaraRule.query.all()
        return jsonify([r.to_dict() for r in rules])

    @app.route('/api/stats', methods=['GET'])
    def api_stats():
        """API: Statistiche generali"""
        stats = {
            'total_samples': Sample.query.count(),
            'total_rules': YaraRule.query.count(),
            'enabled_rules': YaraRule.query.filter_by(enabled=True).count(),
            'total_matches': Match.query.count(),
            'samples_by_status': {
                'completed': Sample.query.filter_by(status='completed').count(),
                'scanning': Sample.query.filter_by(status='scanning').count(),
                'pending': Sample.query.filter_by(status='pending').count(),
                'error': Sample.query.filter_by(status='error').count()
            }
        }
        return jsonify(stats)

    @app.errorhandler(404)
    def not_found(error):
        """Handler 404"""
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Not found'}), 404
        return render_template('404.html'), 404

    @app.errorhandler(500)
    def internal_error(error):
        """Handler 500"""
        logger.error(f"Errore interno: {error}")
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Internal server error'}), 500
        return render_template('500.html'), 500


# Esegui l'applicazione
if __name__ == '__main__':
    app = create_app(os.environ.get('FLASK_ENV', 'development'))
    app.run(
        host=app.config['HOST'],
        port=app.config['PORT'],
        debug=app.config['DEBUG']
    )
