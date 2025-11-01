from PIL import Image

# Convertir le texte en binaire
def text_to_binary(text):
    return ''.join(format(ord(c), '08b') for c in text)

# Convertir le binaire en texte
def binary_to_text(binary):
    chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
    return ''.join(chr(int(c, 2)) for c in chars)

# Cacher un message dans une image
def hide_message(image_path, secret_text, output_path):
    img = Image.open(image_path)
    binary_msg = text_to_binary(secret_text) + '1111111111111110'  # marqueur de fin
    data = img.getdata()

    new_data = []
    msg_index = 0

    for pixel in data:
        if msg_index < len(binary_msg):
            r, g, b = pixel[:3]
            r = (r & ~1) | int(binary_msg[msg_index])  # changer le dernier bit de r
            msg_index += 1
            new_pixel = (r, g, b)
            new_data.append(new_pixel)
        else:
            new_data.append(pixel)

    img.putdata(new_data)
    img.save(output_path)
    return output_path

# Extraire un message d'une image
def reveal_message(image_path):
    img = Image.open(image_path)
    data = img.getdata()
    binary_msg = ""

    for pixel in data:
        r, g, b = pixel[:3]
        binary_msg += str(r & 1)

        if binary_msg.endswith("1111111111111110"):
            break

    binary_msg = binary_msg[:-16]  # enlever le marqueur de fin
    return binary_to_text(binary_msg)
