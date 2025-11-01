from django import forms

class EncryptForm(forms.Form):
    to_user = forms.CharField(label='Destinataire (username)', max_length=150)
    algorithm = forms.ChoiceField(choices=[
        ('caesar', 'Caesar'),
        ('affine', 'Affine'),
        ('hill', 'Hill'),
        ('playfair', 'Playfair'),
    ])
    plaintext = forms.CharField(widget=forms.Textarea(attrs={'rows':4}))
    # algorithm params
    shift = forms.IntegerField(required=False, initial=3)
    a = forms.IntegerField(required=False)
    b = forms.IntegerField(required=False)
    hill_matrix = forms.CharField(required=False, help_text='e.g. 3,3;2,5 for 2x2')
    playfair_key = forms.CharField(required=False)

class DecryptForm(forms.Form):
    algorithm = forms.ChoiceField(choices=[
        ('caesar', 'Caesar'),
        ('affine', 'Affine'),
        ('hill', 'Hill'),
        ('playfair', 'Playfair'),
    ])
    ciphertext = forms.CharField(widget=forms.Textarea(attrs={'rows':4}))
    shift = forms.IntegerField(required=False)
    a = forms.IntegerField(required=False)
    b = forms.IntegerField(required=False)
    hill_matrix = forms.CharField(required=False)
    playfair_key = forms.CharField(required=False)

class StegoForm(forms.Form):
    carrier = forms.FileField()
    hidden_text = forms.CharField(widget=forms.Textarea)