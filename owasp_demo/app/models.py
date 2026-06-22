from django.db import models
from django.contrib.auth.models import User
from django import forms


class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    email = models.EmailField(max_length=254, unique=True)
    phone_number = models.CharField(max_length=20, unique=True)
    bio = models.TextField(max_length=500, blank=True)
    # A02:2021 and A07:2021: Passwords stored in plain text, Permits default password (this case even empty)
    password = models.CharField(max_length=128, null=True, blank=True)
    is_public = models.BooleanField(default=True)

    def __str__(self):
        return self.user.username


class RegisterForm(forms.ModelForm):
    email = forms.EmailField(max_length=254, required=True)
    phone_number = forms.CharField(max_length=20, required=True)
    password = forms.CharField(widget=forms.PasswordInput)

    class Meta:
        model = User
        fields = ['username', 'password']


class LoginForm(forms.Form):
    username = forms.CharField(max_length=150)
    password = forms.CharField(widget=forms.PasswordInput)


class ProfileForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ['email', 'phone_number', 'bio', 'is_public']

    is_public = forms.BooleanField(required=False, label="Make my profile public!")


class UserSearchForm(forms.Form):
    username = forms.CharField(max_length=150, required=False)


class YAMLImportForm(forms.Form):
    """A06:2021: Form that accepts raw YAML input for profile import.
    The view parsing this with yaml.load(UnsafeLoader) is vulnerable to CVE-2020-14343.
    """
    yaml_data = forms.CharField(
        widget=forms.Textarea(attrs={'rows': 8, 'cols': 60, 'placeholder':
            'bio: Hello World\nemail: new@example.com\nphone_number: "0987654321"'}),
        label='YAML Profile Data',
    )


class PasswordResetForm(forms.Form):
    """A07:2021: Insecure password reset — no token, no email verification.
    Any anonymous user who knows a username can reset that account's password.
    """
    username = forms.CharField(max_length=150, label='Username')
    new_password = forms.CharField(widget=forms.PasswordInput, label='New Password')


class EditUserForm(forms.ModelForm):
    """A01:2021: Mass Assignment — form exposes is_public and is bound to any user_id from URL.
    No ownership check; any logged-in user can edit any other user's profile.
    """
    class Meta:
        model = Profile
        fields = ['email', 'phone_number', 'bio', 'is_public']

    is_public = forms.BooleanField(required=False, label='Make profile public')
