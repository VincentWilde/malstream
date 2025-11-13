"""
Malstream-Lite Rules API
API per gestione regole Yara (CRUD)
"""
from flask import Blueprint, request, jsonify
from datetime import datetime
from pathlib import Path

from models import db, YaraRule
from scanner.yara_scanner import YaraScanner

# Blueprint per le API delle regole
rules_api = Blueprint('rules_api', __name__, url_prefix='/api/rules')


@rules_api.route('', methods=['GET'])
def list_rules():
    """
    GET /api/rules - Lista tutte le regole

    Query params:
        - enabled: true/false (filtra per regole abilitate)
        - category: string (filtra per categoria)
    """
    query = YaraRule.query

    # Filtri
    enabled = request.args.get('enabled')
    if enabled is not None:
        query = query.filter_by(enabled=enabled.lower() == 'true')

    category = request.args.get('category')
    if category:
        query = query.filter_by(category=category)

    rules = query.all()
    return jsonify([rule.to_dict() for rule in rules])


@rules_api.route('/<int:rule_id>', methods=['GET'])
def get_rule(rule_id):
    """GET /api/rules/<id> - Dettagli di una regola"""
    rule = YaraRule.query.get_or_404(rule_id)
    return jsonify(rule.to_dict())


@rules_api.route('', methods=['POST'])
def create_rule():
    """
    POST /api/rules - Crea una nuova regola

    Body JSON:
    {
        "name": "RuleName",
        "content": "rule RuleName { ... }",
        "category": "malware",
        "tags": "trojan,banking",
        "author": "Author Name",
        "description": "Rule description"
    }
    """
    data = request.get_json()

    # Validazione
    if not data or 'content' not in data:
        return jsonify({'error': 'Missing required field: content'}), 400

    content = data['content']

    # Valida la regola Yara
    is_valid, error_message = YaraScanner.validate_rule(content)
    if not is_valid:
        return jsonify({
            'error': 'Invalid Yara rule',
            'validation_error': error_message
        }), 400

    # Estrai metadati dalla regola
    metadata = YaraScanner.extract_rule_metadata(content)

    # Usa il nome dai metadati o dal parametro
    rule_name = data.get('name', metadata.get('name'))
    if not rule_name:
        return jsonify({'error': 'Rule name not found in rule or parameters'}), 400

    # Controlla se esiste già
    existing_rule = YaraRule.query.filter_by(name=rule_name).first()
    if existing_rule:
        return jsonify({'error': f'Rule with name "{rule_name}" already exists'}), 409

    # Crea la regola
    rule = YaraRule(
        name=rule_name,
        content=content,
        category=data.get('category', metadata['meta'].get('category', 'general')),
        tags=data.get('tags', ','.join(metadata['tags'])),
        author=data.get('author', metadata['meta'].get('author', 'Unknown')),
        description=data.get('description', metadata['meta'].get('description', '')),
        is_valid=True,
        enabled=data.get('enabled', True)
    )

    db.session.add(rule)
    db.session.commit()

    # Salva la regola come file .yar
    from flask import current_app
    rules_folder = Path(current_app.config['RULES_FOLDER'])
    rule_file = rules_folder / f'{rule_name}.yar'
    rule_file.write_text(content)

    # Ricarica le regole nello scanner
    current_app.yara_scanner.reload_rules()

    return jsonify(rule.to_dict()), 201


@rules_api.route('/<int:rule_id>', methods=['PUT'])
def update_rule(rule_id):
    """
    PUT /api/rules/<id> - Aggiorna una regola esistente

    Body JSON:
    {
        "content": "rule Updated { ... }",
        "category": "ransomware",
        "enabled": true
    }
    """
    rule = YaraRule.query.get_or_404(rule_id)
    data = request.get_json()

    # Se viene aggiornato il content, valida
    if 'content' in data:
        content = data['content']
        is_valid, error_message = YaraScanner.validate_rule(content)

        if not is_valid:
            return jsonify({
                'error': 'Invalid Yara rule',
                'validation_error': error_message
            }), 400

        rule.content = content
        rule.is_valid = True
        rule.validation_error = None

        # Aggiorna il file .yar
        from flask import current_app
        rules_folder = Path(current_app.config['RULES_FOLDER'])
        rule_file = rules_folder / f'{rule.name}.yar'
        rule_file.write_text(content)

    # Aggiorna altri campi
    if 'category' in data:
        rule.category = data['category']
    if 'tags' in data:
        rule.tags = data['tags']
    if 'author' in data:
        rule.author = data['author']
    if 'description' in data:
        rule.description = data['description']
    if 'enabled' in data:
        rule.enabled = data['enabled']

    rule.updated_at = datetime.utcnow()
    db.session.commit()

    # Ricarica le regole se il content è cambiato
    if 'content' in data:
        from flask import current_app
        current_app.yara_scanner.reload_rules()

    return jsonify(rule.to_dict())


@rules_api.route('/<int:rule_id>', methods=['DELETE'])
def delete_rule(rule_id):
    """DELETE /api/rules/<id> - Elimina una regola"""
    rule = YaraRule.query.get_or_404(rule_id)

    # Elimina il file .yar
    from flask import current_app
    rules_folder = Path(current_app.config['RULES_FOLDER'])
    rule_file = rules_folder / f'{rule.name}.yar'

    if rule_file.exists():
        rule_file.unlink()

    # Elimina dal database (i match sono eliminati in cascade)
    db.session.delete(rule)
    db.session.commit()

    # Ricarica le regole
    current_app.yara_scanner.reload_rules()

    return jsonify({'message': 'Rule deleted successfully'}), 200


@rules_api.route('/<int:rule_id>/toggle', methods=['POST'])
def toggle_rule(rule_id):
    """POST /api/rules/<id>/toggle - Abilita/disabilita una regola"""
    rule = YaraRule.query.get_or_404(rule_id)
    rule.enabled = not rule.enabled
    db.session.commit()

    return jsonify({
        'message': f'Rule {"enabled" if rule.enabled else "disabled"}',
        'rule': rule.to_dict()
    })


@rules_api.route('/import', methods=['POST'])
def import_rules():
    """
    POST /api/rules/import - Importa regole da file .yar

    Multipart form data:
        - file: file .yar da importare
    """
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Empty filename'}), 400

    if not file.filename.endswith('.yar'):
        return jsonify({'error': 'File must be a .yar file'}), 400

    try:
        content = file.read().decode('utf-8')

        # Valida
        is_valid, error_message = YaraScanner.validate_rule(content)
        if not is_valid:
            return jsonify({
                'error': 'Invalid Yara rule',
                'validation_error': error_message
            }), 400

        # Estrai metadati
        metadata = YaraScanner.extract_rule_metadata(content)
        rule_name = metadata.get('name')

        if not rule_name:
            return jsonify({'error': 'Cannot extract rule name from file'}), 400

        # Controlla se esiste già
        existing_rule = YaraRule.query.filter_by(name=rule_name).first()
        if existing_rule:
            return jsonify({'error': f'Rule "{rule_name}" already exists'}), 409

        # Crea la regola
        rule = YaraRule(
            name=rule_name,
            content=content,
            category=metadata['meta'].get('category', 'imported'),
            tags=','.join(metadata['tags']),
            author=metadata['meta'].get('author', 'Unknown'),
            description=metadata['meta'].get('description', ''),
            is_valid=True,
            enabled=True
        )

        db.session.add(rule)
        db.session.commit()

        # Salva il file
        from flask import current_app
        rules_folder = Path(current_app.config['RULES_FOLDER'])
        rule_file = rules_folder / f'{rule_name}.yar'
        rule_file.write_text(content)

        # Ricarica regole
        current_app.yara_scanner.reload_rules()

        return jsonify({
            'message': 'Rule imported successfully',
            'rule': rule.to_dict()
        }), 201

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@rules_api.route('/reload', methods=['POST'])
def reload_rules():
    """POST /api/rules/reload - Ricarica tutte le regole Yara"""
    from flask import current_app

    success = current_app.yara_scanner.reload_rules()

    if success:
        return jsonify({'message': 'Rules reloaded successfully'})
    else:
        return jsonify({'error': 'Failed to reload rules'}), 500


@rules_api.route('/categories', methods=['GET'])
def get_categories():
    """GET /api/rules/categories - Lista delle categorie disponibili"""
    categories = db.session.query(YaraRule.category).distinct().all()
    categories = [c[0] for c in categories if c[0]]

    return jsonify(categories)


def register_rules_api(app):
    """Registra il blueprint delle API regole"""
    app.register_blueprint(rules_api)
