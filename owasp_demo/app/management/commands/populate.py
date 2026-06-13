from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from owasp_demo.app.models import Profile
import random

class Command(BaseCommand):
    # Command to populate the database with dummy users.
    help = 'Populates the database with dummy users'

    def add_arguments(self, parser):
        parser.add_argument('num_users', type=int, help='Number of users to create')

    def handle(self, *args, **kwargs):
        num_users = kwargs['num_users']
        for i in range(num_users):
            username = f'user{i}'
            email = f'user{i}@example.com'
            password = f'password{i}{i}{i}'
            phone_number = f'123456789{i}'
            is_public = random.choice([True, False])
            user = User.objects.create_user(
                username=username,
                email=email,
                password=password
            )
            Profile.objects.create(
                user=user,
                email=email,
                phone_number=phone_number,
                password=password,
                is_public=is_public
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f'Successfully created user {username} with profile set to {is_public}'
                )
            )
