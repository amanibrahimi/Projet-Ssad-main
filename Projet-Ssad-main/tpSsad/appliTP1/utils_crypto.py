import string
import math
from itertools import product
from math import gcd
import random
import hmac
import hashlib


ALPH = string.ascii_uppercase
ALPH_LEN = len(ALPH)
CHAR_TO_INDEX = {c:i for i,c in enumerate(ALPH)}
INDEX_TO_CHAR = {i:c for i,c in enumerate(ALPH)}

# -- Caesar --

def caesar_encrypt(plaintext, shift):
    result = ""
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result


def caesar_decrypt(ciphertext, shift):
    return caesar_encrypt(ciphertext, -shift)

# -- Affine --

def egcd(a, b):
    if a == 0:
        return (b, 0, 1)
    g, y, x = egcd(b % a, a)
    return (g, x - (b // a) * y, y)


def modinv(a, m):
    g, x, y = egcd(a % m, m)
    if g != 1:
        return None
    return x % m


def affine_encrypt(plaintext, a, b):
    s = ''
    for ch in plaintext.upper():
        if ch in CHAR_TO_INDEX:
            x = CHAR_TO_INDEX[ch]
            s += INDEX_TO_CHAR[(a * x + b) % ALPH_LEN]
        else:
            s += ch
    return s


def affine_decrypt(ciphertext, a, b):
    inv = modinv(a, ALPH_LEN)
    if inv is None:
        raise ValueError('a has no inverse mod 26')
    s = ''
    for ch in ciphertext.upper():
        if ch in CHAR_TO_INDEX:
            y = CHAR_TO_INDEX[ch]
            s += INDEX_TO_CHAR[(inv * (y - b)) % ALPH_LEN]
        else:
            s += ch
    return s

# -- Playfair --

def matrice_key(key):
    key = key.replace("J", "I").upper()
    matrice = []
    existe = set()

    for c in key:
        if c not in existe and c.isalpha():
            matrice.append(c)
            existe.add(c)

    for c in "ABCDEFGHIKLMNOPQRSTUVWXYZ":  
        if c not in existe:
            matrice.append(c)
            
    result = []
    for i in range(0, 25, 5):
        result.append(matrice[i:i+5])
    return result
    


def former_text(text):
    
    text = text.replace("J", "I")
    text = text.upper()

    letters_only = ""
    for c in text:
        if c.isalpha():     
            letters_only += c

    new_text_clair = ""
    i = 0

    while i < len(letters_only):
        a = letters_only[i] 

        if i + 1 < len(letters_only):
            b = letters_only[i + 1]
        else:
            b = 'X'         

        if a == b:
            new_text_clair += a + 'X'   
            i += 1                 
        else:
            new_text_clair += a + b     
            i += 2                 

    if len(new_text_clair) % 2 != 0:
        new_text_clair += 'X'

    return new_text_clair



def find_position(matrice, letter):
    for i, row in enumerate(matrice):
        if letter in row:
            return i, row.index(letter)
    return None


def playfair_encrypt(text_clair, key):
    matrice = matrice_key(key)
    text_clair = text_clair.replace("J", "I").replace("j", "i")
    text = former_text(text_clair)
    text_chiffrer = ""

    for i in range(0, len(text), 2):
        a, b = text[i], text[i+1]
        ligne_a, col_a = find_position(matrice, a)
        ligne_b, col_b = find_position(matrice, b)

        if ligne_a == ligne_b:
            text_chiffrer += matrice[ligne_a][(col_a + 1) % 5]
            text_chiffrer += matrice[ligne_b][(col_b + 1) % 5]
        elif col_a == col_b:
            text_chiffrer += matrice[(ligne_a + 1) % 5][col_a]
            text_chiffrer += matrice[(ligne_b + 1) % 5][col_b]
        else:
            text_chiffrer += matrice[ligne_a][col_b]
            text_chiffrer += matrice[ligne_b][col_a]

    return text_chiffrer



def playfair_decrypt(text_chiffrer, key):
    matrice = matrice_key(key)
    
    text = ""
    for c in text_chiffrer:
        if c.isalpha():
            text += c.upper()

    # Vérification que le texte a une longueur paire
    if len(text) % 2 != 0:
        raise ValueError("Le texte chiffré doit avoir une longueur paire.")

    pt = ""
    i = 0
    while i < len(text):
        a, b = text[i], text[i+1]
        ra, ca = find_position(matrice, a)
        rb, cb = find_position(matrice, b)
        if ra == rb:
            pt += matrice[ra][(ca - 1) % 5] + matrice[rb][(cb - 1) % 5]
        elif ca == cb:
            pt += matrice[(ra - 1) % 5][ca] + matrice[(rb - 1) % 5][cb]
        else:
            pt += matrice[ra][cb] + matrice[rb][ca]
        i += 2

    return pt



def nettoyer_texte_dechiffre(texte):
    propre = ""
    i = 0
    while i < len(texte):
        # Si un X est entre deux lettres identiques, on l'enlève
        if i < len(texte) - 2 and texte[i] == texte[i+2] and texte[i+1] == 'X':
            propre += texte[i]
            i += 2
        else:
            propre += texte[i]
            i += 1

    # Si le dernier caractère est un X ajouté pour compléter, on le supprime
    if propre.endswith('X'):
        propre = propre[:-1]
    return propre

if __name__ == "__main__":
    key = input("👉 Entre la clé (ex: SECRET) : ").strip()
    text_clair = input("👉 Entre le message clair (ex: HELLO WORLD) : ").strip()
    ct = playfair_encrypt(text_clair, key)
    print("\nchiffrement",ct)
    print("Test déchiffrement:", playfair_decrypt(ct, key))


# -- Hill Cipher (sans NumPy) --

# === ALPHABET ET CONSTANTES ===
ALPHABET = [chr(i) for i in range(65, 91)] + [chr(i) for i in range(97, 123)]  # A-Z + a-z
m = len(ALPHABET)
char_to_num = {ch: i for i, ch in enumerate(ALPHABET)}
num_to_char = {i: ch for i, ch in enumerate(ALPHABET)}

# === OUTILS MATHÉMATIQUES ===
def mod_inverse(a, m):
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def det_mod_recursive(A):
    n = len(A)
    if n == 1:
        return A[0][0] % m
    if n == 2:
        a, b = A[0]
        c, d = A[1]
        return (a * d - b * c) % m
    det = 0
    for j in range(n):
        sub = [[A[i][k] for k in range(n) if k != j] for i in range(1, n)]
        det += ((-1)**j) * A[0][j] * det_mod_recursive(sub)
    return det % m

def matrix_minor(A, i, j):
    return [[A[x][y] for y in range(len(A)) if y != j] for x in range(len(A)) if x != i]

def matrix_adjugate(A):
    n = len(A)
    adj = [[0]*n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = matrix_minor(A, i, j)
            adj[j][i] = ((-1)**(i+j) * det_mod_recursive(minor)) % m
    return adj

def matrix_inverse_mod(A):
    det = det_mod_recursive(A)
    det_inv = mod_inverse(det, m)
    if det_inv is None:
        return None
    adj = matrix_adjugate(A)
    n = len(A)
    inv = [[(det_inv * adj[i][j]) % m for j in range(n)] for i in range(n)]
    return inv

def matrix_mul_mod(A, B):
    n = len(A)
    res = [0] * n
    for i in range(n):
        for j in range(n):
            res[i] += A[i][j] * B[j]
        res[i] %= m
    return res

# === CONVERSIONS ===
def text_to_numbers(text):
    return [char_to_num[c] for c in text if c in char_to_num]

def numbers_to_text(nums):
    return ''.join(num_to_char[n % m] for n in nums)

# === MATRICE CLÉ ===
def key_to_matrix(key, n):
    nums = text_to_numbers(key)
    while len(nums) < n*n:
        nums += nums
    nums = nums[:n*n]
    return [nums[i*n:(i+1)*n] for i in range(n)]

# === CBC SIMPLE ===
def encrypt_cbc(message, A):
    n = len(A)
    nums = text_to_numbers(message)
    pad = (n - len(nums) % n) % n
    nums += [char_to_num['X']] * pad
    IV = [random.randint(0, m-1) for _ in range(n)]
    cipher_nums = []
    prev_block = IV[:]
    for i in range(0, len(nums), n):
        block = nums[i:i+n]
        mixed = [(block[j] + prev_block[j]) % m for j in range(n)]
        C = matrix_mul_mod(A, mixed)
        cipher_nums.extend(C)
        prev_block = C[:]
    return numbers_to_text(cipher_nums), IV

def decrypt_cbc(ciphertext, A, IV):
    n = len(A)
    nums = text_to_numbers(ciphertext)
    A_inv = matrix_inverse_mod(A)
    if A_inv is None:
        return None
    plain_nums = []
    prev_block = IV[:]
    for i in range(0, len(nums), n):
        C = nums[i:i+n]
        mixed = matrix_mul_mod(A_inv, C)
        block = [(mixed[j] - prev_block[j]) % m for j in range(n)]
        plain_nums.extend(block)
        prev_block = C[:]
    return numbers_to_text(plain_nums).rstrip('X')

# === TAG HMAC & PACKET ===
def compute_tag(key_text, ciphertext):
    data = f"HILLMSG|{ciphertext}".encode('utf-8')
    return hmac.new(key_text.encode('utf-8'), data, hashlib.sha256).hexdigest()

# === FONCTIONS PRINCIPALES ===
def hill_encrypt(message, key, n):
    A = key_to_matrix(key, n)
    if matrix_inverse_mod(A) is None:
        raise ValueError("La clé n'est pas inversible mod 52.")
    cipher, IV = encrypt_cbc(message, A)
    tag = compute_tag(key, cipher)
    packet = f"HILLMSG|{cipher}|{tag}"
    return cipher, IV, A, tag, packet

def hill_decrypt(ciphertext, key, n, IV):
    A = key_to_matrix(key, n)
    if matrix_inverse_mod(A) is None:
        raise ValueError("La clé n'est pas inversible mod 52.")
    plain = decrypt_cbc(ciphertext, A, IV)
    return plain