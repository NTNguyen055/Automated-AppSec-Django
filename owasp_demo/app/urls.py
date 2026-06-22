from django.urls import path
from django.contrib.auth import views as auth_views

from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('register/', views.register, name='register'),
    path('login/', views.login, name='login'),
    path('profile/', views.profile, name='profile'),
    path('logout/', auth_views.LogoutView.as_view(next_page='index'), name='logout'),
    path('search_users/', views.search_users, name='search_users'),
    path('user_profile/<int:user_id>/', views.user_profile, name='user_profile'),
    path('import_profile/', views.import_profile, name='import_profile'),         # A06:2021
    path('admin_panel/', views.admin_panel, name='admin_panel'),                  # A01:2021 — Privilege Escalation
    path('edit_user/<int:user_id>/', views.edit_user, name='edit_user'),          # A01:2021 — IDOR Write
    path('reset_password/', views.reset_password, name='reset_password'),         # A07:2021 — Insecure Reset
]
