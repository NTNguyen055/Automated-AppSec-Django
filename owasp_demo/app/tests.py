import os
from unittest.mock import patch

from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from .models import Profile


class SecurityFlawTests(TestCase):

    def setUp(self):
        self.client = Client()
        self.testuser1 = User.objects.create_user(username='testuser1', password='password000')
        self.testuser1.save()
        Profile.objects.create(
            user=self.testuser1,
            email='testuser1@example.com',
            phone_number='12345',
            password='password000'
        )

        self.testuser2 = User.objects.create_user(username='testuser2', password='password123')
        self.testuser2.save()
        Profile.objects.create(
            user=self.testuser2,
            email='testuser2@example.com',
            phone_number='67890',
            password='password123'
        )

        self.testuser3 = User.objects.create_user(username='testuser3', password='password456')
        self.testuser3.save()
        Profile.objects.create(
            user=self.testuser3,
            email='testuser3@example.com',
            phone_number='54321',
            password='password456'
        )

    def test_register_password_stored_in_plain_text(self):
        response = self.client.post(reverse('register'), {
            'username': 'testuser4',
            'password': 'password789',
            'email': 'testuser4@example.com',
            'phone_number': '98765'
        })
        self.assertEqual(response.status_code, 302)
        new_user = User.objects.get(username='testuser4')
        self.assertEqual(new_user.profile.password, 'password789')

    @patch('app.views.logger')
    def test_login_no_logging(self, mock_logger):
        response = self.client.post(reverse('login'), {
            'username': 'testuser1',
            'password': 'wrong123'
        })
        self.assertContains(response, "Invalid login. Your username or password was wrong.")
        mock_logger.error.assert_not_called()

    def test_error_handling_reveals_stack_trace(self):
        response = self.client.post(reverse('login'), {
            'username': 'someuser',
            'password': 'somepassword123'
        })
        self.assertContains(response, "Error:")
        self.assertContains(response, "Traceback")

    def test_sql_injection(self):
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('search_users'), {'username': "' OR 1=1 --"})
        self.assertEqual(response.status_code, 200)
        self.assertGreater(len(response.context['users']), 2)

    def test_broken_access_control(self):
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('user_profile', args=[self.testuser2.id]))
        self.assertEqual(response.status_code, 200)

    # --- A03:2021: XSS Tests ---

    def test_stored_xss_in_bio(self):
        """Stored XSS: malicious script stored in bio field is rendered unescaped"""
        xss_payload = '<script>alert("Stored XSS")</script>'
        # Attacker updates their own bio with XSS payload
        self.client.login(username='testuser1', password='password000')
        self.client.post(reverse('profile'), {
            'email': 'testuser1@example.com',
            'phone_number': '12345',
            'bio': xss_payload,
            'is_public': True,
        })
        self.client.logout()

        # Victim (testuser2) views testuser1's profile page
        self.client.login(username='testuser2', password='password123')
        response = self.client.get(reverse('user_profile', args=[self.testuser1.id]))
        self.assertEqual(response.status_code, 200)
        # Payload appears unescaped in the response — script will execute in real browser
        self.assertIn(xss_payload, response.content.decode())

    def test_reflected_xss_in_search(self):
        """Reflected XSS: script in search query is reflected back unescaped via |safe"""
        xss_payload = '<script>alert("Reflected XSS")</script>'
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('search_users'), {'username': xss_payload})
        self.assertEqual(response.status_code, 200)
        # Payload appears unescaped in the response — reflected immediately without storage
        self.assertIn(xss_payload, response.content.decode())

    def test_dom_xss_script_in_template(self):
        """DOM-based XSS: template contains inline JS that reads URL params into innerHTML"""
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('search_users'))
        self.assertEqual(response.status_code, 200)
        # Verify the vulnerable innerHTML assignment exists in the page source
        self.assertIn("document.getElementById('notification').innerHTML = msg", response.content.decode())

    # --- A06:2021: Vulnerable and Outdated Components Tests ---

    def test_yaml_normal_profile_update(self):
        """A06:2021 baseline: normal YAML input correctly updates the profile fields"""
        self.client.login(username='testuser1', password='password000')
        yaml_payload = 'bio: "Security Researcher"\nphone_number: "0999999999"'
        response = self.client.post(reverse('import_profile'), {'yaml_data': yaml_payload})
        self.assertEqual(response.status_code, 200)
        # Profile bio was updated from the YAML data
        self.testuser1.profile.refresh_from_db()
        self.assertEqual(self.testuser1.profile.bio, 'Security Researcher')

    def test_yaml_rce_via_unsafe_loader(self):
        """A06:2021: CVE-2020-14343 — !!python/object/apply: tag executes arbitrary Python code.
        Payload calls os.getcwd() as a safe proof-of-concept for Remote Code Execution.
        """
        self.client.login(username='testuser1', password='password000')
        # This payload calls os.getcwd() — proves arbitrary Python execution is possible
        rce_payload = '!!python/object/apply:os.getcwd []'
        response = self.client.post(reverse('import_profile'), {'yaml_data': rce_payload})
        self.assertEqual(response.status_code, 200)
        # Result should be the server's current working directory — RCE confirmed
        self.assertEqual(response.context['result'], os.getcwd())

    def test_yaml_safe_load_blocks_rce(self):
        """A06:2021 — Demonstrates that yaml.safe_load() raises an error for the same RCE payload,
        proving the fix is simply replacing yaml.load(UnsafeLoader) with yaml.safe_load().
        """
        import yaml
        rce_payload = '!!python/object/apply:os.getcwd []'
        # yaml.safe_load() rejects !!python/object tags — raises ConstructorError
        with self.assertRaises(yaml.constructor.ConstructorError):
            yaml.safe_load(rce_payload)

    # --- A01:2021: Broken Access Control — Privilege Escalation & IDOR Write ---

    def test_admin_panel_blocked_for_regular_user(self):
        """A01:2021 baseline: regular user is denied access to admin panel (403)"""
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('admin_panel'))
        self.assertEqual(response.status_code, 403)

    def test_admin_panel_privilege_escalation_via_override(self):
        """A01:2021: Privilege Escalation — appending ?override=1 bypasses is_staff check.
        A regular user gains full admin panel access without any admin privileges.
        """
        self.client.login(username='testuser1', password='password000')
        # Without override: denied
        response = self.client.get(reverse('admin_panel'))
        self.assertEqual(response.status_code, 403)
        # With override=1: full access despite not being staff
        response = self.client.get(reverse('admin_panel') + '?override=1')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'testuser2')  # Admin data visible

    def test_admin_panel_exposes_plaintext_passwords(self):
        """A01:2021 + A02:2021: Admin panel (accessed via override) shows plain-text passwords"""
        self.client.login(username='testuser1', password='password000')
        response = self.client.get(reverse('admin_panel') + '?override=1')
        self.assertEqual(response.status_code, 200)
        # Plain-text password of testuser2 is visible in the admin panel response
        self.assertContains(response, 'password123')

    def test_idor_write_modifies_another_users_profile(self):
        """A01:2021: IDOR Write — testuser1 modifies testuser2's profile without permission.
        No ownership check exists; only the user_id in the URL is used.
        """
        self.client.login(username='testuser1', password='password000')
        response = self.client.post(
            reverse('edit_user', args=[self.testuser2.id]),
            {
                'email': 'hacked@attacker.com',
                'phone_number': '00000000000',
                'bio': 'Hacked by testuser1 via IDOR',
                'is_public': True,
            }
        )
        # Follows redirect to user_profile after successful edit
        self.assertEqual(response.status_code, 302)
        self.testuser2.profile.refresh_from_db()
        # testuser2's profile has been modified by testuser1 — IDOR confirmed
        self.assertEqual(self.testuser2.profile.bio, 'Hacked by testuser1 via IDOR')
        self.assertEqual(self.testuser2.profile.email, 'hacked@attacker.com')

    # --- A07:2021: Identification and Authentication Failures ---

    def test_brute_force_no_lockout(self):
        """A07:2021: No account lockout after repeated failed login attempts.
        An attacker can attempt unlimited passwords without being blocked.
        """
        # Attempt 30 consecutive failed logins
        for i in range(30):
            self.client.post(reverse('login'), {
                'username': 'testuser1',
                'password': f'wrongpassword{i}',
            })
        # After 30 failures, account is still active — no lockout mechanism
        response = self.client.post(reverse('login'), {
            'username': 'testuser1',
            'password': 'password000',  # Correct password still works
        })
        self.assertEqual(response.status_code, 302)  # Redirects to profile — login succeeded

    def test_password_reset_without_verification(self):
        """A07:2021: Insecure Password Reset — anonymous user resets another account's password
        without any token, email confirmation, or identity verification.
        """
        # No login — completely anonymous request
        response = self.client.post(reverse('reset_password'), {
            'username': 'testuser1',
            'new_password': 'h4ck3d_by_attacker',
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Password for &#x27;testuser1&#x27; has been reset successfully.")
        # Verify password was actually changed in the database
        self.testuser1.profile.refresh_from_db()
        self.assertEqual(self.testuser1.profile.password, 'h4ck3d_by_attacker')

    def test_username_enumeration_on_reset(self):
        """A05:2021 + A07:2021: Reset endpoint returns different messages for valid vs invalid
        usernames, allowing an attacker to enumerate valid accounts.
        """
        # Known user — success message confirms username exists
        response_valid = self.client.post(reverse('reset_password'), {
            'username': 'testuser1',
            'new_password': 'anything',
        })
        # Unknown user — error message confirms username does NOT exist
        response_invalid = self.client.post(reverse('reset_password'), {
            'username': 'nonexistent_user_xyz',
            'new_password': 'anything',
        })
        self.assertContains(response_valid, "has been reset successfully")
        self.assertContains(response_invalid, "not found")
        # Two different responses = username enumeration confirmed
        self.assertNotEqual(response_valid.content, response_invalid.content)
