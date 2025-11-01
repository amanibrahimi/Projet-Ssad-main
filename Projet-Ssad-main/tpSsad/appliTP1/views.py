from django.shortcuts import render, redirect, get_object_or_404
from rest_framework.decorators import api_view, parser_classes
from rest_framework.response import Response
from rest_framework import status
from rest_framework.parsers import MultiPartParser, FormParser
from .stegano_image import hide_message, reveal_message
import os
from django.conf import settings
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.contrib.auth import login, authenticate, logout
from django.contrib.auth.forms import AuthenticationForm
from django.views.decorators.http import require_http_methods
from rest_framework.decorators import api_view
from typing import Iterable, Callable, Dict, Any, Optional
from rest_framework.response import Response
from .utils_captcha import generate_captcha_into_session, verify_captcha_from_request, brute_force_check_with_captcha, dictionary_attack_with_captcha
import secrets
import string
import random
from django.contrib import messages
import ast
from django.urls import reverse
from .forms import EncryptForm, DecryptForm, StegoForm
from .models import Message, StegoArtifact
from . import utils_crypto, utils_passwords, utils_captcha
from math import gcd
from .utils_crypto import det_mod_recursive, hill_encrypt as hill_encrypt_fn, hill_decrypt as hill_decrypt_fn, nettoyer_texte_dechiffre as nettoyer_texte_dechiffre_fn, m

# Authentication views
def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        form = AuthenticationForm(data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            return redirect('dashboard')
    else:
        form = AuthenticationForm()
    return render(request, 'login.html', {'form': form})

@login_required
def logout_view(request):
    logout(request)
    return redirect('login')

# Dashboard
@login_required
def dashboard(request):
    # recent messages and artifacts for quick access
    recent_sent = Message.objects.filter(sender=request.user).order_by('-created_at')[:6]
    recent_received = Message.objects.filter(receiver=request.user).order_by('-created_at')[:6]
    artifacts = StegoArtifact.objects.filter(owner=request.user).order_by('-created_at')[:6]
    return render(request, 'dashboard.html', {'recent_sent': recent_sent, 'recent_received': recent_received, 'artifacts': artifacts})

# Encrypt
@api_view(['GET', 'POST'])
def encrypt_page(request):
    context = {
        'result': None,
        'algorithm': None,
        'plaintext': '',
        'shift': '',
        'playfair_key': '',
        'hill_message': ''
    }

    if request.method == 'POST':
        # Lire les valeurs du POST (tous les formulaires envoient 'algorithm' caché)
        alg = request.POST.get('algorithm', '').strip().lower()
        action = request.POST.get('action', '').strip().lower()   # 'encrypt' or 'decrypt'
        text = request.POST.get('plaintext', '').strip()

        # Remplir le context pour retourner les valeurs saisies dans le template
        context.update({
            'algorithm': alg,
            'plaintext': text
        })

        try:
            # --- César ---
            if alg == 'caesar':
                shift_raw = request.POST.get('shift', '').strip()
                context['shift'] = shift_raw

                if shift_raw == '':
                    messages.error(request, "Merci de fournir un décalage (ex: 3).")
                elif not shift_raw.lstrip('-').isdigit():   # accepte négatifs si besoin
                    messages.error(request, "Le décalage doit être un entier.")
                else:
                    shift = int(shift_raw)
                    if action == 'encrypt':
                        result = utils_crypto.caesar_encrypt(text, shift)
                    else:
                        result = utils_crypto.caesar_decrypt(text, shift)

                    context['result'] = result

            # --- Playfair ---
            elif alg == 'playfair':
                key = request.POST.get('playfair_key', '').strip()
                context['playfair_key'] = key or ''
                if key == '':
                    messages.warning(request, "Aucun mot-clé fourni, j'utilise 'KEY' par défaut.")
                    key = 'KEY'

                if action == 'encrypt':
                    result = utils_crypto.playfair_encrypt(text, key)
                else:
                    raw = utils_crypto.playfair_decrypt(text, key)
                    # si tu as une fonction pour nettoyer le texte déchiffré :
                    try:
                        result = nettoyer_texte_dechiffre_fn(raw)
                    except NameError:
                        result = raw

                context['result'] = result

            # --- Hill ---
            elif alg == 'hill':
                    if action == 'encrypt':
                        message = request.data.get('message', '').strip()
                        n = request.data.get('n')
                        A = request.data.get('key', None)  # Matrice clé

    
                        if not message or not A or not n:
                            messages.error(request, "Veuillez entrer un message, une clé et n.")

                         # Vérifier que la matrice est carrée
                        if len(A) != n or not all(len(row) == n for row in A):
                             messages.error(request,"La clé doit être une matrice carrée {n}x{n}.")

                        # Vérifier que la matrice est inversible mod 52
                        determinant = det_mod_recursive(A)
                        if gcd(determinant, m) != 1:
                          messages.error(request,  " La matrice n’est pas inversible. Veuillez en entrer une autre.")
                        result_chiffre, _, _ = hill_encrypt_fn(message, A)
                        context['result'] = result_chiffre
                    else:
                        ciphertext = request.data.get('message', '').strip()
                        n = request.data.get('n')
                        A = request.data.get('key', None)

                        # Vérifications
                        if not ciphertext or not A or not n:
                             messages.error(request, "Veuillez entrer un texte chiffré, une clé et n.")

                        if len(A) != n or not all(len(row) == n for row in A):
                            messages.error(request,"La clé doit être une matrice carrée {n}x{n}.")

                        determinant = det_mod_recursive(A)
                        if gcd(determinant, m) != 1:
                             messages.error(request, "La matrice n’est pas inversible. Veuillez en entrer une autre.")

                        result_dechiffre = hill_decrypt_fn(ciphertext, A, last_block_len=1, original_length=len(ciphertext))
                        context['result'] = result_dechiffre

            else:
                messages.error(request, "Algorithme non reconnu ou non fourni.")
        except Exception as e:
            # log + message utilisateur
            messages.error(request, f"Erreur pendant le traitement : {e}")

        # Toujours retourner le contexte complet (le template affichera conditionnellement)
        return render(request, 'encrypt.html', context)

    # GET -> afficher formulaire vide
    return render(request, 'encrypt.html', context)

# Attacks
@require_http_methods(["GET", "POST"])
def attacks_page(request):
    """
    Gère génération et attaques.
    - POST action=generate -> génère un mot de passe et l'affiche.
    - POST action=brute/dict/mitm -> exécute l'attaque sur le 'target' reçu.
    Renvoie au template context contenant:
      - password: mot de passe généré (si generate)
      - attack_report: dict résultat de l'attaque (si attaque lancée)
      - attack_type: string indiquant le type d'attaque exécuté (pour affichage)
    """
    context = {
        "password": None,
        "attack_report": None,
        "attack_type": None,
        "password_v" : None,
    }

    if request.method == "POST":
        action = request.POST.get("action", "")

        # --- Génération du mot de passe ---
        if action == "generate":
            p_type = request.POST.get("type", "3char")
            try:
                if p_type == "3char":
                    alphabet = string.ascii_letters + string.digits
                    pw = "".join(secrets.choice(alphabet) for _ in range(3))
                elif p_type == "5char":
                    pw = "".join(secrets.choice(string.digits) for _ in range(5))
                elif p_type == "6mix":
                    alphabet = string.ascii_letters + string.digits + "+*"
                    pw = "".join(secrets.choice(alphabet) for _ in range(6))
                else:
                    messages.error(request, "Type de mot de passe non reconnu.")
                    return render(request, "attacks.html", context)
                # stocker le mot de passe dans le contexte pour affichage et pour attaques ensuite
                context["password"] = pw
                messages.success(request, "Mot de passe généré.")
            except Exception as e:
                messages.error(request, f"Erreur lors de la génération : {e}")
            return render(request, "attacks.html", context)

        # --- Brute force sur un target donné ---
        elif action == "brute":
            target = request.POST.get("target", "")
            if not target:
                messages.error(request, "Aucun mot de passe cible fourni pour le brute force.")
                return render(request, "attacks.html", context)

            # Choix de generator selon la forme du target (sécurité)
            try:
                # par défaut, tenter détecter un petit espace sûr
                if target.isdigit() and len(target) == 5:
                    generator = utils_passwords.gen_passwords_case2
                    gen_kwargs = {"length": 5}
                    password_v = '5'
                elif all(ch in "234" for ch in target) and len(target) == 3:
                    generator = utils_passwords.gen_passwords_case1
                    gen_kwargs = {"alphabet": "234", "length": 3}
                    password_v = '3'
                else:
                    # fallback sécurisé : tester combinaisons lettres+digits petites longueurs
                    generator = utils_passwords.gen_passwords_case3
                    # si le target est court, on teste jusqu'à sa longueur, sinon on limite à 4
                    gen_kwargs = {"length": min(6, max(1, len(target)))}
                    password_v = '6'

                # appelle la fonction brute_force_check correctement (target, generator, limit, kwargs)
                report = utils_passwords.brute_force_check(
                    target,
                    generator,
                    limit=200_000,  
                    **gen_kwargs
                )

                context["attack_report"] = report
                context['password_v'] = password_v
                context["attack_type"] = "Brute Force"
                context["password"] = target  # on affiche la cible testée dans la mini-box
                # messages résumé
                if report.get("found"):
                    messages.success(request, f"Brute force : mot de passe trouvé en {report['attempts']} essais.")
                else:
                    messages.info(request, f"Brute force : non trouvé ({report.get('stopped_reason')}) après {report['attempts']} essais.")
            except Exception as e:
                messages.error(request, f"Erreur pendant le brute force : {e}")
            return render(request, "attacks.html", context)

        # --- Attaque Dictionnaire ---
        elif action == "dict":
            # On peut recevoir un dictionnaire depuis le formulaire (textarea) ou tester la password générée
            target = request.POST.get("target", "")
            dict_text = request.POST.get("dictionary", "")
            dict_list = [line.strip() for line in dict_text.splitlines() if line.strip()]
            if(len(target)==3):
                 password_v = '3'
            elif(len(target)==5):
                 password_v = '5'
            else:
                password_v='6'

            if not target:
                messages.error(request, "Aucun mot de passe cible fourni pour l'attaque dictionnaire.")
                return render(request, "attacks.html", context)
            if not dict_list:
                messages.error(request, "Dictionnaire vide — ajoute au moins une ligne.")
                return render(request, "attacks.html", context)

            try:
                report = utils_passwords.dictionary_attack(target, dict_list)
                context["attack_report"] = report
                context['password_v'] = password_v
                context["attack_type"] = "Dictionnaire"
                context["password"] = target
                if report.get("found"):
                    messages.success(request, f"Dictionnaire : mot de passe trouvé en {report['attempts']} essais (index {report.get('index')}).")
                else:
                    messages.info(request, f"Dictionnaire : mot de passe NON trouvé après {report['attempts']} essais.")
            except Exception as e:
                messages.error(request, f"Erreur pendant l'attaque dictionnaire : {e}")
            return render(request, "attacks.html", context)

        # --- MITM demo ---
        elif action == "mitm":
            mitm_msg = request.POST.get("mitm_msg", "")
            if not mitm_msg:
                messages.error(request, "Fournis un message pour la démonstration MITM.")
                return render(request, "attacks.html", context)
            try:
                intercepted = mitm_msg.replace("SECRET", "<INTERCEPTED>")
                if(len(target)==3):
                    password_v = '3'
                elif(len(target)==5):
                    password_v = '5'
                else:
                    password_v='6'

                report = {"original": mitm_msg, "intercepted": intercepted}
                context["attack_report"] = report
                context['password_v'] = password_v
                context["attack_type"] = "MITM"
                context["password"] = None
                messages.success(request, "MITM : démonstration effectuée.")
            except Exception as e:
                messages.error(request, f"Erreur lors de la démo MITM : {e}")
            return render(request, "attacks.html", context)

        else:
            messages.error(request, "Action non reconnue.")
            return render(request, "attacks.html", context)

    # GET : simple affichage
    return render(request, "attacks.html", context)

@api_view(['GET'])
def api_captcha_refresh(request):
    """
    GET /api/captcha/refresh
    -> génère un nouveau captcha et le stocke en session.
    (Retourne la valeur pour debug / affichage simple.)
    """
    code = generate_captcha_into_session(request)
    return Response({"captcha": code, "message": "Nouveau captcha généré."})

@api_view(['POST'])
def api_captcha_check(request):
    """
    POST /api/captcha/check
    body JSON ou form-data: {"captcha": "123456"}
    -> vérifie le captcha et renvoie success ou erreur.
    """
    input_value = request.data.get('captcha', '') if hasattr(request, 'data') else request.POST.get('captcha', '')
    ok, msg = verify_captcha_from_request(request, input_value)
    if not ok:
        return Response({"ok": False, "error": msg}, status=400)
    return Response({"ok": True, "message": msg})

def generate_captcha_into_session(request):
    """Génère un captcha simple et le stocke en session (texte brut, pour démo)."""
    captcha_value = ''.join(random.choices(string.ascii_uppercase + string.digits, k=5))
    request.session['captcha_value'] = captcha_value

def verify_captcha_from_request(request, user_input):
    """Vérifie la saisie utilisateur du captcha."""
    stored = request.session.get('captcha_value')
    if not stored:
        return False, "Aucun CAPTCHA généré (rafraîchissez la page)."
    if not user_input:
        return False, "CAPTCHA vide."
    if user_input.upper() != stored:
        return False, "CAPTCHA incorrect."
    # ✅ si correct → on le supprime (1 seule tentative autorisée)
    del request.session['captcha_value']
    return True, "CAPTCHA validé."

# ====== VUE PRINCIPALE ======
@require_http_methods(["GET", "POST"])
def attacks_solution_page(request):
    """
    Vue qui relie chaque attaque (brute, dict, mitm) à la vérification du CAPTCHA.
    - Chaque attaque vérifie le captcha (single-use) avant d'essayer.
    - Les fonctions utils_captcha.* effectuent une vérification 'captcha-aware'.
    """
    context = {
        "password": None,
        "attack_report": None,
        "attack_type": None,
        "password_v": None,
        "captcha_display": request.session.get('captcha_value'),
    }

    # GET -> générer captcha si absent et afficher
    if request.method == "GET":
        if not request.session.get('captcha_value'):
            generate_captcha_into_session(request)
        context["captcha_display"] = request.session.get('captcha_value')
        return render(request, "attacksSolution.html", context)

    # POST
    action = request.POST.get("action", "").strip()

    # Pour les attaques : on récupère la saisie CAPTCHA fournie par le client (string)
    # (nous utilisons cette valeur comme provider qui renverra la même valeur à chaque appel)
    user_captcha = request.POST.get("captcha", "").strip()

    # wrappers callables requis par utils_captcha.*_with_captcha
    # get_captcha retourne la valeur fournie par le client (même valeur à chaque appel)
    def get_captcha():
        return user_captcha

    # verify wrapper appelle la fonction qui accède à la session et consomme le captcha si OK
    def check_captcha(captcha_value: str):
        return verify_captcha_from_request(request, captcha_value)

    # -------------------------------
    # Génération de mot de passe
    # -------------------------------
    if action == "generate":
        p_type = request.POST.get("type", "3char")
        try:
            if p_type == "3char":
                alphabet = string.ascii_letters + string.digits
                pw = "".join(secrets.choice(alphabet) for _ in range(3))
            elif p_type == "5char":
                pw = "".join(secrets.choice(string.digits) for _ in range(5))
            elif p_type == "6mix":
                alphabet = string.ascii_letters + string.digits + "+*"
                pw = "".join(secrets.choice(alphabet) for _ in range(6))
            else:
                messages.error(request, "Type de mot de passe non reconnu.")
                # régénérer captcha pour la prochaine tentative
                generate_captcha_into_session(request)
                context["captcha_display"] = request.session.get('captcha_value')
                return render(request, "attacksSolution.html", context)

            context["password"] = pw
            messages.success(request, f"Mot de passe généré : {pw}")
        except Exception as e:
            messages.error(request, f"Erreur lors de la génération : {e}")

        # Après génération -> nouveau captcha
        generate_captcha_into_session(request)
        context["captcha_display"] = request.session.get('captcha_value')
        return render(request, "attacksSolution.html", context)

    # -------------------------------
    # BRUTE FORCE (captcha-aware)
    # -------------------------------
    if action == "brute":
        target = request.POST.get("target", "").strip()
        if not target:
            messages.error(request, "Aucun mot de passe cible fourni.")
            # new captcha for next try
            generate_captcha_into_session(request)
            context["captcha_display"] = request.session.get('captcha_value')
            return render(request, "attacksSolution.html", context)

        try:
            # choisir le générateur selon target
            if target.isdigit() and len(target) == 5:
                generator = utils_passwords.gen_passwords_case2
                gen_kwargs = {"length": 5}
                password_v = '5'
            elif len(target) == 3 and all(ch in "234" for ch in target):
                generator = utils_passwords.gen_passwords_case1
                gen_kwargs = {"alphabet": "234", "length": 3}
                password_v = '3'
            else:
                generator = utils_passwords.gen_passwords_case3
                gen_kwargs = {"length": min(6, max(1, len(target)))}
                password_v = '6'

            # Appel de la fonction captcha-aware :
            # On passe des callables (get_captcha, check_captcha)
            report = utils_captcha.brute_force_check_with_captcha(
                target=target,
                generator=generator,
                get_captcha_value=get_captcha,
                verify_captcha=check_captcha,
                limit=200_000,
                **gen_kwargs
            )

            context.update({
                "attack_report": report,
                "password_v": password_v,
                "attack_type": "Brute Force",
                "password": target,
            })

            if report.get("found"):
                messages.success(request, f"Mot de passe trouvé en {report['attempts']} essais.")
            else:
                messages.info(request, f"Non trouvé ({report.get('stopped_reason')}).")
        except Exception as e:
            messages.error(request, f"Erreur brute force : {e}")

        # Toujours régénérer un nouveau captcha après la tentative
        generate_captcha_into_session(request)
        context["captcha_display"] = request.session.get('captcha_value')
        return render(request, "attacksSolution.html", context)

    # -------------------------------
    # DICTIONNAIRE (captcha-aware)
    # -------------------------------
    if action == "dict":
        target = request.POST.get("target", "").strip()
        dict_text = request.POST.get("dictionary", "")
        dict_list = [line.strip() for line in dict_text.splitlines() if line.strip()]
        password_v = str(len(target))

        if not target:
            messages.error(request, "Aucun mot de passe cible fourni.")
            generate_captcha_into_session(request)
            context["captcha_display"] = request.session.get('captcha_value')
            return render(request, "attacksSolution.html", context)
        if not dict_list:
            messages.error(request, "Dictionnaire vide.")
            generate_captcha_into_session(request)
            context["captcha_display"] = request.session.get('captcha_value')
            return render(request, "attacksSolution.html", context)

        try:
            report = utils_captcha.dictionary_attack_with_captcha(
                target=target,
                dictionary_list=dict_list,
                get_captcha_value=get_captcha,
                verify_captcha=check_captcha
            )

            context.update({
                "attack_report": report,
                "password_v": password_v,
                "attack_type": "Dictionnaire",
                "password": target,
            })

            if report.get("found"):
                messages.success(request, f"Trouvé en {report['attempts']} essais.")
            else:
                messages.info(request, f"Non trouvé après {report['attempts']} essais.")
        except Exception as e:
            messages.error(request, f"Erreur dictionnaire : {e}")

        generate_captcha_into_session(request)
        context["captcha_display"] = request.session.get('captcha_value')
        return render(request, "attacksSolution.html", context)

    # -------------------------------
    # MITM (demo)
    # -------------------------------
    if action == "mitm":
        mitm_msg = request.POST.get("mitm_msg", "").strip()
        if not mitm_msg:
            messages.error(request, "Message manquant pour la démonstration MITM.")
            generate_captcha_into_session(request)
            context["captcha_display"] = request.session.get('captcha_value')
            return render(request, "attacksSolution.html", context)

        intercepted = mitm_msg.replace("SECRET", "<INTERCEPTED>")
        report = {"original": mitm_msg, "intercepted": intercepted}
        context.update({
            "attack_report": report,
            "attack_type": "MITM",
            "password": None,
        })
        messages.success(request, "MITM : démonstration effectuée.")
        generate_captcha_into_session(request)
        context["captcha_display"] = request.session.get('captcha_value')
        return render(request, "attacksSolution.html", context)

    # -------------------------------
    # Action inconnue
    # -------------------------------
    messages.error(request, "Action non reconnue.")
    generate_captcha_into_session(request)
    context["captcha_display"] = request.session.get('captcha_value')
    return render(request, "attacksSolution.html", context)

# Steganography (demo)
# === API : cacher un message dans une image ===
@api_view(['POST'])
@parser_classes([MultiPartParser, FormParser])
def hide_message_api(request):
    image = request.FILES.get("image")
    secret_text = request.data.get("message")

    if not image or not secret_text:
        return Response({"error": "Image et message sont requis."}, status=400)

    # 🔹 Chemin absolu dans le dossier MEDIA_ROOT
    os.makedirs(settings.MEDIA_ROOT, exist_ok=True)
    input_path = os.path.join(settings.MEDIA_ROOT, "image_originale.png")
    output_path = os.path.join(settings.MEDIA_ROOT, "image_cachee.png")

    # Sauvegarde de l'image reçue
    with open(input_path, 'wb+') as f:
        for chunk in image.chunks():
            f.write(chunk)

    # Appel de la fonction de stéganographie
    hide_message(input_path, secret_text, output_path)

    return Response({
        "message": "✅ Message caché avec succès !",
        "image_resultat": f"{settings.MEDIA_URL}image_cachee.png"
    }, status=status.HTTP_200_OK)


# === API : extraire un message d’une image ===
@api_view(['POST'])
@parser_classes([MultiPartParser, FormParser])
def reveal_message_api(request):
    image = request.FILES.get("image")

    if not image:
        return Response({"error": "Image est requise."}, status=400)

    os.makedirs(settings.MEDIA_ROOT, exist_ok=True)
    input_path = os.path.join(settings.MEDIA_ROOT, "image_a_decoder.png")

    with open(input_path, 'wb+') as f:
        for chunk in image.chunks():
            f.write(chunk)

    try:
        message = reveal_message(input_path)
    except Exception as e:
        return Response({"error": f"Erreur lors du décodage: {str(e)}"}, status=500)

    return Response({"message_secret": message}, status=status.HTTP_200_OK)


# === Interface HTML ===
def stego_page(request):
    result = None

    if request.method == "POST":
        action = request.POST.get("action")
        image = request.FILES.get("image")

        os.makedirs(settings.MEDIA_ROOT, exist_ok=True)

        # 🔹 Cacher un message
        if action == "embed":
            secret_text = request.POST.get("secret", "").strip()
            if not secret_text or not image:
                result = "⚠️ Veuillez fournir un message et une image."
            else:
                input_path = os.path.join(settings.MEDIA_ROOT, "image_originale.png")
                output_path = os.path.join(settings.MEDIA_ROOT, "image_cachee.png")

                with open(input_path, 'wb+') as f:
                    for chunk in image.chunks():
                        f.write(chunk)

                hide_message(input_path, secret_text, output_path)
                result = f"✅ Message caché avec succès ! Fichier enregistré : /media/image_cachee.png"

        # 🔹 Extraire un message
        elif action == "extract":
            if not image:
                result = "⚠️ Veuillez sélectionner une image à analyser."
            else:
                input_path = os.path.join(settings.MEDIA_ROOT, "image_a_decoder.png")
                with open(input_path, 'wb+') as f:
                    for chunk in image.chunks():
                        f.write(chunk)

                try:
                    message = reveal_message(input_path)
                    result = f"💬 Message extrait : {message}"
                except Exception as e:
                    result = f"❌ Erreur lors de l'extraction : {str(e)}"

    return render(request, "stego.html", {"result": result})

# Message history and details
@api_view(['GET', 'POST'])
def messages_history(request):
    sent = Message.objects.filter(sender=request.user).order_by('-created_at')
    received = Message.objects.filter(receiver=request.user).order_by('-created_at')
    return render(request, 'messages.html', {'sent': sent, 'received': received})

@api_view(['GET', 'POST'])
def message_detail(request, pk):
    msg = get_object_or_404(Message, pk=pk)
    # only participants can view
    if request.user != msg.sender and request.user != msg.receiver:
        messages.error(request, 'Accès refusé')
        return redirect('dashboard')
    return render(request, 'message_detail.html', {'msg': msg})

# Modelisation view
@api_view(['GET', 'POST'])
def modelisation_view(request):
    return render(request, 'report.html', {})