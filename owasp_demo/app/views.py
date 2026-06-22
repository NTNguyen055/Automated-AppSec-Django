import logging
import traceback
import yaml  # A06:2021 — PyYAML 5.3.1, vulnerable to CVE-2020-14343

from django.contrib.auth import authenticate, login as auth_login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.http import HttpResponse
from django.shortcuts import render, redirect
from django.views.decorators.csrf import csrf_exempt

from .models import RegisterForm, Profile, LoginForm, ProfileForm, UserSearchForm, YAMLImportForm, PasswordResetForm, EditUserForm


logger = logging.getLogger(__name__)


def index(request):
    return render(request, 'app/index.html')


def register(request):  # A09:2021: No logging
    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            email = form.cleaned_data['email']
            phone_number = form.cleaned_data['phone_number']
            user = User(username=username)
            # A02:2021: Passwords stored in plain text
            # A07:2021: Permits weak passwords, Passwords stored in plain text
            user.password = password
            user.save()
            Profile.objects.create(user=user, email=email, phone_number=phone_number, password=password)
            return redirect('login')
    else:
        form = RegisterForm()
    return render(request, 'app/register.html', {"form": form})


@csrf_exempt
def login(request):  # A09:2021: Logins and failed login are not logged
    try:
        if request.method == 'POST':
            form = LoginForm(request.POST)
            if form.is_valid():
                username = form.cleaned_data['username']
                password = form.cleaned_data['password']
                user = User.objects.get(username=username)
                if user.profile.password == password:
                    auth_login(request, user)
                    return redirect('profile')
                else:  # A05:2021: Error case reveals overly informative error messages to user
                    return HttpResponse("Invalid login. Your username or password was wrong.")
        else:
            form = LoginForm()
        return render(request, 'app/login.html', {'form': form})
    except Exception as e:
        # A05:2021: Error handling reveals stack traces
        return HttpResponse(f"Error: {str(e)}<br>{traceback.format_exc()}")


@login_required
def profile(request):
    user = request.user
    if request.method == 'POST':
        form = ProfileForm(request.POST, instance=user.profile)
        if form.is_valid():
            form.save()
            return redirect('profile')
    else:
        form = ProfileForm(instance=user.profile)
    return render(request, 'app/profile.html', {'form': form})


@login_required
def search_users(request):
    users = []
    # A03:2021: Reflected XSS — raw query string is passed to template and rendered without escaping
    search_query = request.GET.get('username', '')
    if request.method == 'GET':
        form = UserSearchForm(request.GET)
        if form.is_valid():
            username = form.cleaned_data.get('username')
            if username:  # A03:2021: SQL Injection vulnerability
                query = f"""
                    SELECT * FROM auth_user 
                    WHERE username LIKE '%{username}%' 
                    AND id IN (
                        SELECT user_id 
                        FROM app_profile 
                        WHERE is_public = 1
                    )
                """
                users = User.objects.raw(query)
            else:
                query = """
                    SELECT * FROM auth_user 
                    WHERE id IN (
                        SELECT user_id 
                        FROM app_profile 
                        WHERE is_public = 1
                    )
                """
                users = User.objects.raw(query)

    else:
        form = UserSearchForm()
    return render(request, 'app/search_users.html', {'form': form, 'users': users, 'search_query': search_query})


@login_required
def user_profile(request, user_id):
    user = User.objects.get(id=user_id)  # A01:2021: No access control checks
    return render(request, 'app/user_profile.html', {'user': user})


@login_required
def import_profile(request):  # A06:2021: Vulnerable Component — PyYAML 5.3.1 + unsafe yaml.load()
    result = None
    error = None
    if request.method == 'POST':
        form = YAMLImportForm(request.POST)
        if form.is_valid():
            yaml_data = form.cleaned_data['yaml_data']
            try:
                # A06:2021: CVE-2020-14343 — yaml.load() with Loader=yaml.UnsafeLoader allows
                # arbitrary Python object instantiation via !!python/object/apply: YAML tags.
                # An attacker can execute arbitrary code by submitting a crafted YAML payload.
                # Safe fix: replace with yaml.safe_load(yaml_data)
                parsed = yaml.load(yaml_data, Loader=yaml.UnsafeLoader)  # VULNERABLE
                result = parsed
                if isinstance(parsed, dict):
                    profile = request.user.profile
                    if 'bio' in parsed:
                        profile.bio = str(parsed['bio'])
                    if 'email' in parsed:
                        profile.email = str(parsed['email'])
                    if 'phone_number' in parsed:
                        profile.phone_number = str(parsed['phone_number'])
                    profile.save()
            except Exception as e:
                # A05:2021: Error details exposed to the user
                error = str(e)
    else:
        form = YAMLImportForm()
    return render(request, 'app/import_profile.html', {
        'form': form,
        'result': result,
        'error': error,
    })


# ─── A01:2021 — Broken Access Control (Privilege Escalation) ──────────────────

@login_required
def admin_panel(request):
    """A01:2021: Privilege Escalation — the ?override=1 query parameter bypasses
    the is_staff check entirely, allowing any authenticated user to access the admin panel.
    This simulates a hardcoded debug backdoor left in production code.
    """
    override = request.GET.get('override') == '1'
    if not request.user.is_staff and not override:
        # A01:2021: Access denied message leaks that admin panel exists
        return HttpResponse("Access denied: You must be an admin to view this page.", status=403)
    # Admin panel exposes ALL users with their plain-text passwords (A02:2021)
    users = User.objects.all().select_related('profile')
    return render(request, 'app/admin_panel.html', {'users': users})


@login_required
def edit_user(request, user_id):
    """A01:2021: IDOR Write — any logged-in user can modify any other user's profile
    by supplying a different user_id in the URL. No ownership check is performed.
    """
    # A01:2021: No check that request.user.id == user_id
    target_user = User.objects.get(id=user_id)
    if request.method == 'POST':
        form = EditUserForm(request.POST, instance=target_user.profile)
        if form.is_valid():
            form.save()
            return redirect('user_profile', user_id=user_id)
    else:
        form = EditUserForm(instance=target_user.profile)
    return render(request, 'app/edit_user.html', {'form': form, 'target_user': target_user})


# ─── A07:2021 — Identification and Authentication Failures ────────────────────

def reset_password(request):
    """A07:2021: Insecure Password Reset — no token, no email verification, no CAPTCHA.
    Any anonymous user who knows a valid username can take over that account
    by simply submitting a new password. Also leaks valid usernames (A05:2021).
    """
    message = None
    if request.method == 'POST':
        form = PasswordResetForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            new_password = form.cleaned_data['new_password']
            try:
                user = User.objects.get(username=username)
                # A07:2021: Password reset with zero identity verification
                # A02:2021: New password is also stored in plain text
                user.profile.password = new_password
                user.profile.save()
                # A05:2021: Success message confirms the username is valid (username enumeration)
                message = f"Password for '{username}' has been reset successfully."
            except User.DoesNotExist:
                # A05:2021: Different error for unknown user = username enumeration
                message = f"User '{username}' not found."
    else:
        form = PasswordResetForm()
    return render(request, 'app/reset_password.html', {'form': form, 'message': message})
