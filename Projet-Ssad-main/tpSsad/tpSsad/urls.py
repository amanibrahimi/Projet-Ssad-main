"""
URL configuration for tpSsad project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path

urlpatterns = [
    path('admin/', admin.site.urls),
]

from django.urls import path
from appliTP1.views import login_view, logout_view, dashboard, encrypt_page, attacks_page, stego_page,messages_history,message_detail, modelisation_view, attacks_solution_page, api_captcha_check, api_captcha_refresh
from appliTP1.utils_crypto import playfair_decrypt, playfair_encrypt
from django.contrib.auth import views as auth_views

urlpatterns = [
    path('admin/', admin.site.urls),
   path('login/', login_view, name='login'),
    path('logout/', logout_view, name='logout'),
    path('', dashboard, name='dashboard'),
    path('encrypt/', encrypt_page, name='encrypt'),
    path('attacks/', attacks_page, name='attacks'),
    path('attacksSolutions/', attacks_solution_page, name='attacks_solution'),
    path('stego/', stego_page, name='stego'),
    path('messages/', messages_history, name='messages_history'),
    path('messages/<int:pk>/', message_detail, name='message_detail'),
    path('modelisation/', modelisation_view, name='modelisation' ),
    path('captcha/refresh/', api_captcha_refresh, name='api_captcha_refresh'),
    path('captcha/check/',   api_captcha_check,   name='api_captcha_check'),
]
