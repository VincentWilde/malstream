"""
Malstream-Lite Yara Scanner
Scanner Yara per l'analisi di file malware
"""
import yara
import json
import logging
from pathlib import Path
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)


class YaraScanner:
    """Scanner Yara per analizzare file con regole Yara"""

    def __init__(self, rules_folder: Path, timeout: int = 60):
        """
        Inizializza lo scanner Yara

        Args:
            rules_folder: Cartella contenente i file .yar
            timeout: Timeout in secondi per la scansione
        """
        self.rules_folder = Path(rules_folder)
        self.timeout = timeout
        self.compiled_rules = None
        self._load_rules()

    def _load_rules(self) -> None:
        """Carica e compila tutte le regole Yara dalla cartella"""
        try:
            rule_files = {}

            # Cerca tutti i file .yar nella cartella
            for rule_file in self.rules_folder.glob('*.yar'):
                namespace = rule_file.stem
                rule_files[namespace] = str(rule_file)

            if not rule_files:
                logger.warning(f"Nessuna regola Yara trovata in {self.rules_folder}")
                self.compiled_rules = None
                return

            # Compila tutte le regole
            self.compiled_rules = yara.compile(filepaths=rule_files)
            logger.info(f"Caricate {len(rule_files)} regole Yara da {self.rules_folder}")

        except yara.SyntaxError as e:
            logger.error(f"Errore sintassi in regola Yara: {e}")
            self.compiled_rules = None
        except Exception as e:
            logger.error(f"Errore caricamento regole Yara: {e}")
            self.compiled_rules = None

    def reload_rules(self) -> bool:
        """
        Ricarica le regole Yara

        Returns:
            True se il caricamento è riuscito, False altrimenti
        """
        logger.info("Ricaricamento regole Yara...")
        self._load_rules()
        return self.compiled_rules is not None

    def scan_file(self, file_path: Path, max_strings: int = 10) -> List[Dict]:
        """
        Scansiona un file con le regole Yara caricate

        Args:
            file_path: Path del file da scansionare
            max_strings: Numero massimo di stringhe matchate da includere

        Returns:
            Lista di match nel formato:
            [
                {
                    'rule': 'NomeRegola',
                    'namespace': 'namespace',
                    'tags': ['tag1', 'tag2'],
                    'meta': {'author': '...', 'description': '...'},
                    'strings': [
                        {'offset': 123, 'identifier': '$str1', 'data': b'...'},
                        ...
                    ]
                },
                ...
            ]
        """
        if not self.compiled_rules:
            logger.warning("Nessuna regola Yara caricata")
            return []

        if not Path(file_path).exists():
            logger.error(f"File non trovato: {file_path}")
            return []

        try:
            # Esegui la scansione
            matches = self.compiled_rules.match(
                str(file_path),
                timeout=self.timeout
            )

            results = []
            for match in matches:
                # Estrai le stringhe matchate (limitate)
                matched_strings = []
                for string_match in match.strings[:max_strings]:
                    matched_strings.append({
                        'offset': string_match.instances[0].offset if string_match.instances else 0,
                        'identifier': string_match.identifier,
                        'data': string_match.instances[0].matched_data.decode('utf-8', errors='replace')
                            if string_match.instances else ''
                    })

                results.append({
                    'rule': match.rule,
                    'namespace': match.namespace,
                    'tags': list(match.tags),
                    'meta': dict(match.meta),
                    'strings': matched_strings
                })

            logger.info(f"Scansione completata: {len(results)} match trovati per {file_path.name}")
            return results

        except yara.TimeoutError:
            logger.error(f"Timeout durante la scansione di {file_path}")
            return []
        except Exception as e:
            logger.error(f"Errore durante la scansione di {file_path}: {e}")
            return []

    @staticmethod
    def validate_rule(rule_content: str) -> tuple[bool, Optional[str]]:
        """
        Valida una regola Yara

        Args:
            rule_content: Contenuto della regola Yara

        Returns:
            Tuple (is_valid, error_message)
        """
        try:
            yara.compile(source=rule_content)
            return True, None
        except yara.SyntaxError as e:
            return False, str(e)
        except Exception as e:
            return False, f"Errore validazione: {str(e)}"

    @staticmethod
    def extract_rule_metadata(rule_content: str) -> Dict:
        """
        Estrae i metadati da una regola Yara (nome, meta, etc.)

        Args:
            rule_content: Contenuto della regola Yara

        Returns:
            Dizionario con i metadati estratti
        """
        metadata = {
            'name': None,
            'meta': {},
            'tags': []
        }

        try:
            # Compila la regola per estrarre i metadati
            rules = yara.compile(source=rule_content)

            # Itera le regole compilate (dovrebbe essere una sola)
            for rule in rules:
                metadata['name'] = rule.identifier
                metadata['meta'] = dict(rule.meta) if hasattr(rule, 'meta') else {}
                metadata['tags'] = list(rule.tags) if hasattr(rule, 'tags') else []
                break

        except Exception as e:
            logger.error(f"Errore estrazione metadati: {e}")

        return metadata


def create_default_rules(rules_folder: Path) -> None:
    """
    Crea alcune regole Yara di esempio nella cartella

    Args:
        rules_folder: Cartella dove salvare le regole
    """
    rules_folder.mkdir(parents=True, exist_ok=True)

    # Regola di esempio 1: Detect PE files
    pe_rule = """rule Detect_PE_File {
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
"""

    # Regola di esempio 2: Suspicious strings
    suspicious_rule = """rule Suspicious_Strings {
    meta:
        author = "Malstream-Lite"
        description = "Detect suspicious strings in files"
        category = "generic"

    strings:
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $reg = "regedit" nocase
        $download = "DownloadFile" nocase
        $exec = "WScript.Shell" nocase

    condition:
        2 of them
}
"""

    # Salva le regole
    (rules_folder / 'pe_detection.yar').write_text(pe_rule)
    (rules_folder / 'suspicious_strings.yar').write_text(suspicious_rule)

    logger.info(f"Regole di esempio create in {rules_folder}")
