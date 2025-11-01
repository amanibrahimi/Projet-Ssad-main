from django.db import models
from django.contrib.auth.models import User

class Message(models.Model):
    sender = models.ForeignKey(User, related_name='sent_messages', on_delete=models.CASCADE)
    receiver = models.ForeignKey(User, related_name='received_messages', on_delete=models.CASCADE)
    plaintext = models.TextField(blank=True)
    ciphertext = models.TextField(blank=True)
    algorithm = models.CharField(max_length=50)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.sender} -> {self.receiver} [{self.algorithm}] @ {self.created_at}"

class StegoArtifact(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
    carrier_filename = models.CharField(max_length=255)
    hidden_text = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)