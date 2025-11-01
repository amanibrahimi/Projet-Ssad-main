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


def crypter_playfair(text_clair, key):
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



def decrypter_playfair(text_chiffrer, key):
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
    ct = crypter_playfair(text_clair, key)
    print("\nchiffrement",ct)
    print("Test déchiffrement:", decrypter_playfair(ct, key))