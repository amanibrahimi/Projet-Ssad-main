# app/utils_captcha.py
import random
import time
import time
from typing import Iterable, Callable, Dict, Any, Optional, Tuple


MAX_FAILED_ATTEMPTS = 3
BLOCK_SECONDS_AFTER_MAX = 300  # 5 minutes blocage après trop d'échecs (optionnel)

def generate_captcha_into_session(request):
    """
    Génère un code numérique (6 chiffres) et le stocke dans la session.
    Retourne la valeur (utile pour affichage en dev).
    """
    code = str(random.randint(100000, 999999))
    request.session['captcha_value'] = code
    request.session['captcha_failed'] = 0
    # optional: store timestamp to allow expiration
    request.session['captcha_generated_at'] = int(time.time())
    return code

def is_captcha_blocked(request):
    """
    Retourne True si l'utilisateur est bloqué à cause de trop d'échecs.
    """
    fails = request.session.get('captcha_failed', 0)
    blocked_ts = request.session.get('captcha_blocked_at')
    if fails >= MAX_FAILED_ATTEMPTS:
        if blocked_ts:
            # si on définit un délai, vérifier s'il est expiré
            import time
            if int(time.time()) - int(blocked_ts) < BLOCK_SECONDS_AFTER_MAX:
                return True
            else:
                # débloquer
                request.session['captcha_failed'] = 0
                request.session.pop('captcha_blocked_at', None)
                return False
        return True
    return False

def verify_captcha_from_request(request, user_input):
    """
    Vérifie le captcha saisi contre la session.
    Renvoie (ok: bool, message: str).
    Met à jour le compteur d'échecs et éventuellement bloque.
    """
    stored = request.session.get('captcha_value')
    if stored is None:
        return False, "Aucun CAPTCHA actif — recharge la page."

    if is_captcha_blocked(request):
        return False, "Trop de tentatives échouées — réessaye plus tard."

    if str(user_input).strip() != str(stored).strip():
        # incrémente le compteur
        fails = request.session.get('captcha_failed', 0) + 1
        request.session['captcha_failed'] = fails
        if fails >= MAX_FAILED_ATTEMPTS:
            # marquer l'heure de blocage
            import time
            request.session['captcha_blocked_at'] = int(time.time())
            return False, f"CAPTCHA incorrect — trop de tentatives (>{MAX_FAILED_ATTEMPTS}). Blocage temporaire."
        return False, f"CAPTCHA incorrect — tentatives: {fails}/{MAX_FAILED_ATTEMPTS}."
    # si correct -> reset compteur et suppression du captcha
    request.session['captcha_failed'] = 0
    request.session.pop('captcha_value', None)
    request.session.pop('captcha_generated_at', None)
    request.session.pop('captcha_blocked_at', None)
    return True, "CAPTCHA validé."

def brute_force_check_with_captcha(
    target: str,
    generator: Callable[..., Iterable[str]],
    get_captcha_value: Callable[[], str],
    verify_captcha: Callable[[str], Tuple[bool, str]],
    limit: int = 200_000,
    *gen_args,
    **gen_kwargs
) -> Dict[str, Any]:
    """
    Parcourt les mots de passe fournis par generator(...).
    Avant d'essayer chaque candidat, appelle `get_captcha_value()` pour obtenir
    la valeur du captcha, puis `verify_captcha(captcha)`.

    - Si verify_captcha renvoie (False, msg) -> arrêt avec stopped_reason='captcha_failed'.
    - Si verify_captcha renvoie (True, _) -> on teste le candidat courant.
    - S'arrête si trouvé, si limite atteinte ou si iterable épuisé.

    Retour: dict {found, attempts, candidate, time_seconds, stopped_reason, captcha_msg (opt)}.
    """
    start = time.time()
    attempts = 0

    # Support : generator peut être callable ou déjà un itérable
    try:
        iterable = generator(*gen_args, **gen_kwargs)
    except TypeError:
        iterable = generator

    for pw in iterable:
        # Obtenir captcha pour cette tentative (le provider doit retourner la valeur actuelle)
        captcha_val = get_captcha_value()
        ok, msg = verify_captcha(captcha_val)
        if not ok:
            return {
                "found": False,
                "attempts": attempts,
                "candidate": None,
                "time_seconds": time.time() - start,
                "stopped_reason": "captcha_failed",
                "captcha_msg": msg
            }

        # Captcha validé → essayer le mot de passe courant
        attempts += 1
        if pw == target:
            return {
                "found": True,
                "attempts": attempts,
                "candidate": pw,
                "time_seconds": time.time() - start,
                "stopped_reason": "found"
            }

        if attempts >= limit:
            return {
                "found": False,
                "attempts": attempts,
                "candidate": None,
                "time_seconds": time.time() - start,
                "stopped_reason": f"limit ({limit})"
            }

    return {
        "found": False,
        "attempts": attempts,
        "candidate": None,
        "time_seconds": time.time() - start,
        "stopped_reason": "exhausted"
    }


def dictionary_attack_with_captcha(
    target: str,
    dictionary_list: Iterable[str],
    get_captcha_value: Callable[[], str],
    verify_captcha: Callable[[str], Tuple[bool, str]]
) -> Dict[str, Any]:
    """
    Recherche linéaire dans dictionary_list. Avant chaque essai on vérifie le captcha.
    Si verify_captcha renvoie False => arrêt immédiat et return stopped_reason='captcha_failed'.
    """
    start = time.time()
    attempts = 0

    for idx, word in enumerate(dictionary_list, start=1):
        captcha_val = get_captcha_value()
        ok, msg = verify_captcha(captcha_val)
        if not ok:
            return {
                "found": False,
                "index": None,
                "attempts": attempts,
                "time_seconds": time.time() - start,
                "stopped_reason": "captcha_failed",
                "captcha_msg": msg
            }

        attempts += 1
        if word == target:
            return {
                "found": True,
                "index": idx,
                "attempts": attempts,
                "time_seconds": time.time() - start,
                "stopped_reason": "found"
            }

    return {
        "found": False,
        "index": None,
        "attempts": attempts,
        "time_seconds": time.time() - start,
        "stopped_reason": "exhausted"
    }