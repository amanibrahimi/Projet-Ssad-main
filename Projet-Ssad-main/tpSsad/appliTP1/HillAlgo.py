from math import gcd


ALPHABET = [chr(i) for i in range(65, 91)] + [chr(i) for i in range(97, 123)]
m = len(ALPHABET)  # 52 lettres


char_to_num = {ch: i for i, ch in enumerate(ALPHABET)}
num_to_char = {i: ch for i, ch in enumerate(ALPHABET)}


#  Fonctions mathématiques

def mod_inverse(a, m):
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def det_mod_recursive(A):
    """Déterminant mod m pour une matrice n x n (méthode récursive)."""
    n = len(A)
    if n == 1:
        return A[0][0] % m
    if n == 2:
        a, b = A[0]
        c, d = A[1]
        return (a*d - b*c) % m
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

def matrix_mul_mod(A, B, mod):
    n = len(A)
    res = [0] * n
    for i in range(n):
        for j in range(len(B)):
            res[i] += A[i][j] * B[j]
        res[i] %= mod
    return res

def matrix_inverse_mod(A):
    det = det_mod_recursive(A)
    det_inv = mod_inverse(det, m)
    if det_inv is None:
        return None
    adj = matrix_adjugate(A)
    n = len(A)
    inv = [[(det_inv * adj[i][j]) % m for j in range(n)] for i in range(n)]
    return inv


def text_to_numbers(text):
    return [char_to_num[c] for c in text if c in char_to_num]

def numbers_to_text(nums):
    return ''.join(num_to_char[n % m] for n in nums)


def encrypt(message, A):
  
    n = len(A)
    nums = text_to_numbers(message)         
    original_length = len(nums)           
    pad = (n - len(nums) % n) % n
    last_block_len = len(nums) % n or n
    nums += [char_to_num['X']] * pad       
    cipher_nums = []
    for i in range(0, len(nums), n):
        P = nums[i:i+n]
        C = matrix_mul_mod(A, P, m)
        cipher_nums.extend(C)

    result = numbers_to_text(cipher_nums)
    return result, last_block_len, original_length


def decrypt(ciphertext, A, last_block_len=None, original_length=None):
    
    n = len(A)
    nums = text_to_numbers(ciphertext)
    pad = (n - len(nums) % n) % n
    nums += [char_to_num['X']] * pad

    A_inv = matrix_inverse_mod(A)
    if A_inv is None:
        return None

    plain_nums = []
    for i in range(0, len(nums), n):
        C = nums[i:i+n]
        P = matrix_mul_mod(A_inv, C, m)
        plain_nums.extend(P)

    text = numbers_to_text(plain_nums)

    text = text.rstrip('X')

    if original_length is not None:
        return text[:original_length]
    return text