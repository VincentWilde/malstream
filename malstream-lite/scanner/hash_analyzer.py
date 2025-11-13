"""
Malstream-Lite Hash Analyzer
Analisi hash e metadati dei file (FASE 3)
"""
import hashlib
import logging
from pathlib import Path
from typing import Dict, Optional

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

try:
    import magic
    MAGIC_AVAILABLE = True
except ImportError:
    MAGIC_AVAILABLE = False

logger = logging.getLogger(__name__)


class HashAnalyzer:
    """Analizzatore per hash e metadati di file"""

    @staticmethod
    def calculate_hashes(file_path: Path) -> Dict[str, str]:
        """
        Calcola gli hash MD5, SHA1 e SHA256 di un file

        Args:
            file_path: Path del file

        Returns:
            Dizionario con gli hash: {'md5': '...', 'sha1': '...', 'sha256': '...'}
        """
        md5_hash = hashlib.md5()
        sha1_hash = hashlib.sha1()
        sha256_hash = hashlib.sha256()

        try:
            with open(file_path, 'rb') as f:
                # Leggi il file in chunk per gestire file grandi
                for chunk in iter(lambda: f.read(4096), b''):
                    md5_hash.update(chunk)
                    sha1_hash.update(chunk)
                    sha256_hash.update(chunk)

            return {
                'md5': md5_hash.hexdigest(),
                'sha1': sha1_hash.hexdigest(),
                'sha256': sha256_hash.hexdigest()
            }
        except Exception as e:
            logger.error(f"Errore calcolo hash per {file_path}: {e}")
            return {'md5': '', 'sha1': '', 'sha256': ''}

    @staticmethod
    def get_file_type(file_path: Path) -> str:
        """
        Determina il tipo di file usando python-magic

        Args:
            file_path: Path del file

        Returns:
            Stringa con il tipo di file
        """
        if not MAGIC_AVAILABLE:
            # Fallback: usa l'estensione
            return file_path.suffix.lstrip('.')

        try:
            file_type = magic.from_file(str(file_path), mime=True)
            return file_type
        except Exception as e:
            logger.error(f"Errore rilevamento tipo file per {file_path}: {e}")
            return 'unknown'

    @staticmethod
    def extract_pe_metadata(file_path: Path) -> Optional[Dict]:
        """
        Estrae metadati da file PE (Windows executables)

        Args:
            file_path: Path del file PE

        Returns:
            Dizionario con i metadati PE o None se non è un PE
        """
        if not PEFILE_AVAILABLE:
            logger.warning("pefile non disponibile, metadati PE non estratti")
            return None

        try:
            pe = pefile.PE(str(file_path))

            metadata = {
                'is_exe': pe.is_exe(),
                'is_dll': pe.is_dll(),
                'is_driver': pe.is_driver(),
                'machine': pe.FILE_HEADER.Machine,
                'sections': [],
                'imports': [],
                'exports': [],
                'resources': []
            }

            # Sezioni
            for section in pe.sections:
                metadata['sections'].append({
                    'name': section.Name.decode('utf-8', errors='replace').strip('\x00'),
                    'virtual_address': hex(section.VirtualAddress),
                    'virtual_size': section.Misc_VirtualSize,
                    'raw_size': section.SizeOfRawData
                })

            # Import
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT[:10]:  # Limita a 10
                    dll_name = entry.dll.decode('utf-8', errors='replace')
                    functions = [imp.name.decode('utf-8', errors='replace')
                                 for imp in entry.imports[:5] if imp.name]  # Prime 5 funzioni
                    metadata['imports'].append({
                        'dll': dll_name,
                        'functions': functions
                    })

            # Export
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:10]:  # Limita a 10
                    if exp.name:
                        metadata['exports'].append(exp.name.decode('utf-8', errors='replace'))

            pe.close()
            return metadata

        except pefile.PEFormatError:
            logger.debug(f"{file_path} non è un file PE valido")
            return None
        except Exception as e:
            logger.error(f"Errore estrazione metadati PE da {file_path}: {e}")
            return None

    @staticmethod
    def extract_strings(file_path: Path, min_length: int = 4, max_strings: int = 100) -> list[str]:
        """
        Estrae le stringhe leggibili da un file

        Args:
            file_path: Path del file
            min_length: Lunghezza minima delle stringhe
            max_strings: Numero massimo di stringhe da estrarre

        Returns:
            Lista di stringhe estratte
        """
        strings = []

        try:
            with open(file_path, 'rb') as f:
                current_string = b''

                while len(strings) < max_strings:
                    byte = f.read(1)
                    if not byte:
                        break

                    # Caratteri ASCII stampabili
                    if 32 <= byte[0] <= 126:
                        current_string += byte
                    else:
                        if len(current_string) >= min_length:
                            strings.append(current_string.decode('ascii', errors='ignore'))
                        current_string = b''

                # Ultima stringa
                if len(current_string) >= min_length and len(strings) < max_strings:
                    strings.append(current_string.decode('ascii', errors='ignore'))

        except Exception as e:
            logger.error(f"Errore estrazione stringhe da {file_path}: {e}")

        return strings

    @staticmethod
    def analyze_file(file_path: Path) -> Dict:
        """
        Analisi completa di un file: hash, tipo, metadati PE, stringhe

        Args:
            file_path: Path del file

        Returns:
            Dizionario con tutti i dati analizzati
        """
        analysis = {
            'hashes': HashAnalyzer.calculate_hashes(file_path),
            'file_type': HashAnalyzer.get_file_type(file_path),
            'size': file_path.stat().st_size,
            'pe_metadata': None,
            'strings': []
        }

        # Se è un PE, estrai metadati
        if 'application/x-dosexec' in analysis['file_type'] or file_path.suffix.lower() in ['.exe', '.dll']:
            analysis['pe_metadata'] = HashAnalyzer.extract_pe_metadata(file_path)

        # Estrai stringhe
        analysis['strings'] = HashAnalyzer.extract_strings(file_path, max_strings=50)

        return analysis
