# utils_passwords.py
import itertools
import string
import time
from typing import Iterable, Callable, Dict, Any, Optional

# ===============================================================
# ===============  GÉNÉRATEURS DE MOTS DE PASSE  =================
# ===============================================================

def gen_passwords_case1(alphabet: Optional[str] = None, length: int = 3) -> Iterable[str]:
    """
    Génère toutes les combinaisons d'un alphabet donné de longueur `length`.
    Par défaut alphabet = '234' et length = 3.
    Exemple: 234 → 222, 223, 224, 232, ...
    """
    if alphabet is None:
        alphabet = '234'
    if length < 1:
        raise ValueError("length must be >= 1")
    for tup in itertools.product(alphabet, repeat=length):
        yield "".join(tup)


def gen_passwords_case2(alphabet: Optional[str] = None, length: int = 5) -> Iterable[str]:
    """
    Génère toutes les combinaisons de chiffres (par défaut 0-9) de longueur `length`.
    Exemple: 00000, 00001, ..., 99999
    """
    if alphabet is None:
        alphabet = '0123456789'
    if length < 1:
        raise ValueError("length must be >= 1")
    for tup in itertools.product(alphabet, repeat=length):
        yield "".join(tup)


def gen_passwords_case3(alphabet: Optional[str] = None, length: int = 6) -> Iterable[str]:
    """
    Génère toutes les combinaisons lettres + chiffres + symboles.
    Par défaut alphabet = ascii_letters + digits + '+*'.
    ATTENTION: espace de recherche gigantesque pour length >= 6.
    """
    if alphabet is None:
        alphabet = string.ascii_letters + string.digits + "+*"
    if length < 1:
        raise ValueError("length must be >= 1")
    for tup in itertools.product(alphabet, repeat=length):
        yield "".join(tup)


# ===============================================================
# ======================  BRUTE FORCE  ===========================
# ===============================================================

def brute_force_check(target: str,
                      generator: Callable[..., Iterable[str]],
                      limit: int = 200_000,
                      *gen_args,
                      **gen_kwargs) -> Dict[str, Any]:
    """
    Parcourt les mots de passe générés et cherche à trouver `target`.
    S'arrête dès que le mot de passe est trouvé ou si on atteint `limit`.

    Retourne un dict clair :
      {
        "found": bool,
        "attempts": int,
        "candidate": Optional[str],
        "time_seconds": float,
        "stopped_reason": "found" | "limit" | "exhausted"
      }
    """
    start = time.time()
    attempts = 0

    # Gérer le cas où generator est un itérable ou une fonction
    try:
        iterable = generator(*gen_args, **gen_kwargs)
    except TypeError:
        iterable = generator

    for pw in iterable:
        attempts += 1
        if pw == target:
            return {
                "found": True,
                "attempts": attempts,
                "candidate": pw,
                "time_seconds": time.time() - start,
                "stopped_reason": "found"
            }

        # Sécurité : éviter les boucles infinies
        if attempts >= limit:
            return {
                "found": False,
                "attempts": attempts,
                "candidate": None,
                "time_seconds": time.time() - start,
                "stopped_reason": f"limit ({limit})"
            }

    # Si on a tout épuisé sans trouver
    return {
        "found": False,
        "attempts": attempts,
        "candidate": None,
        "time_seconds": time.time() - start,
        "stopped_reason": "exhausted"
    }


# ===============================================================
# =====================  DICTIONNAIRE  ===========================
# ===============================================================

def dictionary_attack(target: str, dictionary_list: Iterable[str]) -> Dict[str, Any]:
    """
    Cherche `target` dans une liste (ou fichier) de mots de passe.
    Retourne:
      {
        "found": bool,
        "index": Optional[int],
        "attempts": int,
        "time_seconds": float
      }
    """
    start = time.time()
    for idx, word in enumerate(dictionary_list, start=1):
        if word == target:
            return {
                "found": True,
                "index": idx,
                "attempts": idx,
                "time_seconds": time.time() - start
            }

    # Si pas trouvé :
    return {
        "found": False,
        "index": None,
        "attempts": len(list(dictionary_list)),
        "time_seconds": time.time() - start
    }
