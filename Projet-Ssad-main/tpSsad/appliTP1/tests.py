from django.test import TestCase

# Create your tests here.
from rest_framework.test import APITestCase
from django.urls import reverse
from rest_framework import status
from django.test import TestCase
from rest_framework.test import APIClient


class CesarCipherTests(APITestCase):

    def test_encrypt(self):
        url = reverse('cesar_encrypt')
        response = self.client.post(url, {
            'message': 'HELLO',
            'shift': 3
        }, format='json')

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data['encrypted'], 'KHOOR')

    def test_decrypt(self):
        url = reverse('cesar_decrypt')
        response = self.client.post(url, {
            'message': 'KHOOR',
            'shift': 3
        }, format='json')

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data['decrypted'], 'HELLO')


class PlayfairCipherTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.key = "SECRET"
        self.plaintext = "HELLO WORLD"

    def test_playfair_encryption(self):
        response = self.client.post('/crypter/playfair/', {
            "key": self.key,
            "text": self.plaintext
        }, format='json')

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("texte_chiffré", response.data)
        print(" Texte chiffré :", response.data["texte_chiffré"])

    def test_playfair_decryption(self):
        # D'abord chiffrer pour obtenir un texte chiffré correct
        encrypt_response = self.client.post('/crypter/playfair/', {
            "key": self.key,
            "text": self.plaintext
        }, format='json')

        self.assertEqual(encrypt_response.status_code, status.HTTP_200_OK)
        ciphertext = encrypt_response.data["texte_chiffré"]

        # Puis déchiffrer
        decrypt_response = self.client.post('/decrypter/playfair/', {
            "key": self.key,
            "text": ciphertext
        }, format='json')

        self.assertEqual(decrypt_response.status_code, status.HTTP_200_OK)
        self.assertIn("texte_déchiffré", decrypt_response.data)

        decrypted_text = decrypt_response.data["texte_déchiffré"]
        print("Texte déchiffré :", decrypted_text)

        # Vérifie qu'on retrouve le message original (à quelques X près)
        cleaned_input = self.plaintext.replace(" ", "").replace("J", "I").upper()
        cleaned_decrypted = decrypted_text.replace(" ", "").replace("J", "I").upper()
        self.assertTrue(cleaned_input.startswith(cleaned_decrypted[:len(cleaned_input)]))
        