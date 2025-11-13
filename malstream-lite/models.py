"""
Malstream-Lite Database Models
Modelli SQLAlchemy per il database
"""
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Sample(db.Model):
    """Modello per i campioni di malware analizzati"""
    __tablename__ = 'samples'

    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    md5 = db.Column(db.String(32), unique=True, index=True)
    sha1 = db.Column(db.String(40), index=True)
    sha256 = db.Column(db.String(64), index=True)
    size = db.Column(db.Integer)
    file_type = db.Column(db.String(100))

    # Status analisi
    status = db.Column(db.String(20), default='pending')  # pending, scanning, completed, error
    error_message = db.Column(db.Text, nullable=True)

    # Metadati
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    scanned_at = db.Column(db.DateTime, nullable=True)
    source = db.Column(db.String(50), default='upload')  # upload, malware_bazaar, etc.

    # Relazioni
    matches = db.relationship('Match', backref='sample', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Sample {self.filename} ({self.md5})>'

    def to_dict(self):
        """Converte il sample in dizionario"""
        return {
            'id': self.id,
            'filename': self.filename,
            'md5': self.md5,
            'sha1': self.sha1,
            'sha256': self.sha256,
            'size': self.size,
            'file_type': self.file_type,
            'status': self.status,
            'uploaded_at': self.uploaded_at.isoformat() if self.uploaded_at else None,
            'scanned_at': self.scanned_at.isoformat() if self.scanned_at else None,
            'source': self.source,
            'match_count': self.matches.count()
        }


class YaraRule(db.Model):
    """Modello per le regole Yara"""
    __tablename__ = 'yara_rules'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), unique=True, nullable=False, index=True)
    content = db.Column(db.Text, nullable=False)

    # Metadati
    category = db.Column(db.String(100), index=True)  # ransomware, trojan, apt, etc.
    tags = db.Column(db.String(255))  # CSV di tag
    author = db.Column(db.String(100))
    description = db.Column(db.Text)

    # Status
    enabled = db.Column(db.Boolean, default=True, index=True)
    is_valid = db.Column(db.Boolean, default=True)
    validation_error = db.Column(db.Text, nullable=True)

    # Timestamp
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relazioni
    matches = db.relationship('Match', backref='rule', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<YaraRule {self.name}>'

    def to_dict(self):
        """Converte la regola in dizionario"""
        return {
            'id': self.id,
            'name': self.name,
            'content': self.content,
            'category': self.category,
            'tags': self.tags.split(',') if self.tags else [],
            'author': self.author,
            'description': self.description,
            'enabled': self.enabled,
            'is_valid': self.is_valid,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'match_count': self.matches.count()
        }


class Match(db.Model):
    """Modello per i match tra regole e samples"""
    __tablename__ = 'matches'

    id = db.Column(db.Integer, primary_key=True)
    sample_id = db.Column(db.Integer, db.ForeignKey('samples.id'), nullable=False, index=True)
    rule_id = db.Column(db.Integer, db.ForeignKey('yara_rules.id'), nullable=False, index=True)

    # Dettagli match
    rule_name = db.Column(db.String(255), index=True)  # Denormalizzato per performance
    matched_strings = db.Column(db.Text)  # JSON array di stringhe matchate

    # Timestamp
    matched_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    # Indice composto per evitare duplicati
    __table_args__ = (
        db.Index('idx_sample_rule', 'sample_id', 'rule_id'),
    )

    def __repr__(self):
        return f'<Match sample_id={self.sample_id} rule={self.rule_name}>'

    def to_dict(self):
        """Converte il match in dizionario"""
        import json
        return {
            'id': self.id,
            'sample_id': self.sample_id,
            'rule_id': self.rule_id,
            'rule_name': self.rule_name,
            'matched_strings': json.loads(self.matched_strings) if self.matched_strings else [],
            'matched_at': self.matched_at.isoformat() if self.matched_at else None
        }


class ScanTask(db.Model):
    """Modello per tracciare i task asincroni (Fase 4)"""
    __tablename__ = 'scan_tasks'

    id = db.Column(db.String(36), primary_key=True)  # UUID del task RQ
    sample_id = db.Column(db.Integer, db.ForeignKey('samples.id'), nullable=False, index=True)

    # Status
    status = db.Column(db.String(20), default='queued', index=True)  # queued, started, finished, failed
    result = db.Column(db.Text, nullable=True)  # JSON result
    error = db.Column(db.Text, nullable=True)

    # Timestamp
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    started_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self):
        return f'<ScanTask {self.id} status={self.status}>'

    def to_dict(self):
        """Converte il task in dizionario"""
        return {
            'id': self.id,
            'sample_id': self.sample_id,
            'status': self.status,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'finished_at': self.finished_at.isoformat() if self.finished_at else None,
            'error': self.error
        }
