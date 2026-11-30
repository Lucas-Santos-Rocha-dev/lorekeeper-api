from datetime import timedelta

from django.conf import settings
from django.contrib.admin.sites import AdminSite
from django.contrib.auth import authenticate, get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase
from unittest.mock import Mock, patch

from rest_framework.test import APIRequestFactory
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework.test import APIClient

from .admin import UserAdmin, UserCreationForm
from .serializers import REGISTRATION_CONFLICT_MESSAGE, UserRegistrationSerializer

User = get_user_model()


class UserModelTests(TestCase):
    def test_create_user_rejects_empty_email(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(email='', password='strong-test-password')

    def test_create_user_rejects_whitespace_email(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(email='   ', password='strong-test-password')

    def test_create_user_normalizes_email_and_hashes_password(self):
        user = User.objects.create_user(
            email='  USER@Example.COM ',
            password='strong-test-password',
        )

        self.assertEqual(user.email, 'user@example.com')
        self.assertNotEqual(user.password, 'strong-test-password')
        self.assertTrue(user.check_password('strong-test-password'))
        self.assertFalse(hasattr(user, 'username'))

    def test_authenticate_with_email_without_username(self):
        User.objects.create_user(
            email='user@example.com',
            password='strong-test-password',
        )

        authenticated_user = authenticate(
            email='user@example.com',
            password='strong-test-password',
        )

        self.assertIsNotNone(authenticated_user)
        self.assertEqual(authenticated_user.email, 'user@example.com')

    def test_create_superuser_sets_required_permissions(self):
        user = User.objects.create_superuser(
            email='admin@example.com',
            password='strong-test-password',
        )

        self.assertTrue(user.is_staff)
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.is_active)

    def test_create_superuser_requires_password(self):
        with self.assertRaises(ValueError):
            User.objects.create_superuser(email='admin@example.com')

    def test_superuser_has_usable_password(self):
        user = User.objects.create_superuser(
            email='admin@example.com',
            password='strong-test-password',
        )

        self.assertTrue(user.has_usable_password())

    def test_email_is_unique(self):
        User.objects.create_user(email='user@example.com', password='strong-test-password')

        with self.assertRaises(IntegrityError):
            User.objects.create_user(email='user@example.com', password='another-password')

    def test_user_primary_key_is_uuid(self):
        user = User.objects.create_user(email='user@example.com', password='strong-test-password')

        self.assertEqual(user._meta.pk.get_internal_type(), 'UUIDField')

    def test_custom_user_and_rest_framework_permissions_are_configured(self):
        self.assertEqual(settings.AUTH_USER_MODEL, 'accounts.User')
        self.assertEqual(
            settings.REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'],
            ('rest_framework.permissions.IsAuthenticated',),
        )

    def test_admin_creation_form_uses_user_manager_without_username(self):
        form = UserCreationForm(data={
            'email': 'admin@example.com',
            'password1': 'strong-test-password',
            'password2': 'strong-test-password',
            'is_active': True,
            'is_staff': True,
            'is_superuser': False,
        })
        self.assertTrue(form.is_valid(), form.errors)

        user = form.save()

        self.assertEqual(user.email, 'admin@example.com')
        self.assertTrue(user.check_password('strong-test-password'))

    def test_admin_creation_form_validates_password(self):
        form = UserCreationForm(data={
            'email': 'new-user@example.com',
            'password1': 'password',
            'password2': 'password',
            'is_active': True,
            'is_staff': False,
            'is_superuser': False,
        })

        self.assertFalse(form.is_valid())
        self.assertIn('password2', form.errors)

    def test_non_superuser_admin_cannot_change_privileges(self):
        user = User.objects.create_user(
            email='user@example.com',
            password='strong-test-password',
            is_staff=False,
            is_superuser=False,
        )
        request = Mock(user=Mock(is_superuser=False))
        admin = UserAdmin(User, AdminSite())
        form_class = admin.get_form(request, user)
        form = form_class(data={
            'email': user.email,
            'password': user.password,
            'is_active': True,
            'is_staff': True,
            'is_superuser': True,
            'groups': [],
            'user_permissions': [],
            'last_login': '',
            'date_joined_0': user.date_joined.strftime('%Y-%m-%d'),
            'date_joined_1': user.date_joined.strftime('%H:%M:%S'),
        }, instance=user)

        self.assertTrue(form.fields['is_staff'].disabled)
        self.assertTrue(form.fields['is_superuser'].disabled)
        self.assertTrue(form.fields['groups'].disabled)
        self.assertTrue(form.fields['user_permissions'].disabled)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertFalse(form.cleaned_data['is_staff'])
        self.assertFalse(form.cleaned_data['is_superuser'])

    def test_superuser_admin_can_change_privileges(self):
        user = User.objects.create_user(
            email='user@example.com',
            password='strong-test-password',
        )
        request = Mock(user=Mock(is_superuser=True))
        form_class = UserAdmin(User, AdminSite()).get_form(request, user)
        form = form_class(instance=user)

        self.assertFalse(form.fields['is_staff'].disabled)
        self.assertFalse(form.fields['is_superuser'].disabled)


class JWTConfigurationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            email='jwt-user@example.com',
            password='strong-test-password',
        )
        self.factory = APIRequestFactory()

    def obtain_tokens(self):
        request = self.factory.post(
            '/token/',
            {'email': self.user.email, 'password': 'strong-test-password'},
            format='json',
        )
        return TokenObtainPairView.as_view()(request)

    def test_token_pair_emission_and_configured_durations(self):
        response = self.obtain_tokens()

        self.assertEqual(response.status_code, 200)
        access = AccessToken(response.data['access'])
        refresh = RefreshToken(response.data['refresh'])
        self.assertEqual(access['exp'] - access['iat'], 15 * 60)
        self.assertEqual(refresh['exp'] - refresh['iat'], 7 * 24 * 60 * 60)
        self.assertEqual(settings.SIMPLE_JWT['ACCESS_TOKEN_LIFETIME'].total_seconds(), 15 * 60)
        self.assertEqual(settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME'].total_seconds(), 7 * 24 * 60 * 60)

    def test_refresh_rotates_and_blacklists_previous_token(self):
        pair = self.obtain_tokens()
        old_refresh = pair.data['refresh']
        request = self.factory.post('/token/refresh/', {'refresh': old_refresh}, format='json')

        response = TokenRefreshView.as_view()(request)

        self.assertEqual(response.status_code, 200)
        new_refresh = response.data['refresh']
        self.assertNotEqual(new_refresh, old_refresh)
        with self.assertRaises(TokenError):
            RefreshToken(old_refresh).check_blacklist()

        rejected_request = self.factory.post(
            '/token/refresh/',
            {'refresh': old_refresh},
            format='json',
        )
        rejected_response = TokenRefreshView.as_view()(rejected_request)
        self.assertEqual(rejected_response.status_code, 401)


class AuthenticationAPITests(TestCase):
    register_url = '/api/auth/register/'
    login_url = '/api/auth/login/'
    refresh_url = '/api/auth/refresh/'
    logout_url = '/api/auth/logout/'
    me_url = '/api/auth/me/'
    password = 'X7!nQp4-Long-Passphrase'

    def setUp(self):
        self.client = APIClient()

    def register_payload(self, **overrides):
        payload = {
            'email': 'new.user@example.com',
            'password': self.password,
            'first_name': 'New',
            'last_name': 'User',
        }
        payload.update(overrides)
        return payload

    def create_user(self, email='person@example.com', **fields):
        return User.objects.create_user(
            email=email,
            password=self.password,
            first_name='Test',
            last_name='Person',
            **fields,
        )

    def login(self, email='person@example.com', password=None):
        return self.client.post(
            self.login_url,
            {'email': email, 'password': password or self.password},
            format='json',
        )

    def test_register_creates_user_without_issuing_tokens(self):
        response = self.client.post(
            self.register_url,
            self.register_payload(email='  NEW.USER@EXAMPLE.COM  '),
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(
            set(response.data),
            {'id', 'email', 'first_name', 'last_name', 'date_joined'},
        )
        self.assertEqual(response.data['email'], 'new.user@example.com')
        self.assertNotIn('access', response.data)
        self.assertNotIn('refresh', response.data)
        user = User.objects.get(email='new.user@example.com')
        self.assertTrue(user.check_password(self.password))
        self.assertNotEqual(user.password, self.password)

    def test_register_rejects_duplicate_email_case_insensitively(self):
        self.create_user(email='new.user@example.com')

        response = self.client.post(
            self.register_url,
            self.register_payload(email='NEW.USER@EXAMPLE.COM'),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('email', response.data)

    def test_register_rejects_invalid_email(self):
        response = self.client.post(
            self.register_url,
            self.register_payload(email='invalid-email'),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('email', response.data)

    def test_register_rejects_weak_password(self):
        response = self.client.post(
            self.register_url,
            self.register_payload(password='password'),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('password', response.data)

    def test_register_rejects_password_similar_to_user_attributes(self):
        similar_password = 'UncommonGamerName'
        response = self.client.post(
            self.register_url,
            self.register_payload(
                first_name=similar_password,
                password=similar_password,
            ),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('password', response.data)

    def test_register_rejects_password_similar_to_email(self):
        email = 'candidate@example.com'
        response = self.client.post(
            self.register_url,
            self.register_payload(email=email, password=email),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('password', response.data)

    def test_register_rejects_password_similar_to_last_name(self):
        last_name = 'UncommonSurnameForValidation'
        response = self.client.post(
            self.register_url,
            self.register_payload(last_name=last_name, password=last_name),
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('password', response.data)

    def test_register_duplicate_email_returns_generic_conflict(self):
        self.create_user(email='new.user@example.com')

        validation_conflict = self.client.post(
            self.register_url,
            self.register_payload(email='NEW.USER@EXAMPLE.COM'),
            format='json',
        )

        competing_email = 'race.user@example.com'
        original_is_valid = UserRegistrationSerializer.is_valid

        def validate_then_insert_competing_user(serializer, *args, **kwargs):
            is_valid = original_is_valid(serializer, *args, **kwargs)
            if is_valid:
                User.objects.create_user(
                    email=serializer.validated_data['email'],
                    password=self.password,
                )
            return is_valid

        with patch(
            'accounts.serializers.UserRegistrationSerializer.is_valid',
            new=validate_then_insert_competing_user,
        ):
            database_conflict = self.client.post(
                self.register_url,
                self.register_payload(email=competing_email),
                format='json',
            )

        self.assertEqual(validation_conflict.status_code, 400)
        self.assertEqual(database_conflict.status_code, 400)
        self.assertEqual(validation_conflict.data, database_conflict.data)
        self.assertEqual(
            database_conflict.data,
            {'email': [REGISTRATION_CONFLICT_MESSAGE]},
        )
        self.assertTrue(User.objects.filter(email=competing_email).exists())
        self.assertEqual(User.objects.filter(email=competing_email).count(), 1)

    def test_register_requires_all_fields(self):
        for field in ('email', 'password', 'first_name', 'last_name'):
            payload = self.register_payload()
            payload.pop(field)
            with self.subTest(field=field):
                response = self.client.post(self.register_url, payload, format='json')
                self.assertEqual(response.status_code, 400)
                self.assertIn(field, response.data)

    def test_register_ignores_client_supplied_admin_fields(self):
        response = self.client.post(
            self.register_url,
            self.register_payload(is_staff=True, is_superuser=True),
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        user = User.objects.get(email='new.user@example.com')
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)

    def test_login_returns_access_and_refresh_tokens(self):
        self.create_user()

        response = self.login()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.data), {'access', 'refresh'})
        self.assertTrue(AccessToken(response.data['access']))
        self.assertTrue(RefreshToken(response.data['refresh']))

    def test_login_rejects_wrong_or_unknown_credentials_generically(self):
        self.create_user()
        wrong_password = self.login(password='incorrect-password')
        unknown_email = self.login(email='missing@example.com')

        self.assertEqual(wrong_password.status_code, 401)
        self.assertEqual(unknown_email.status_code, 401)
        self.assertEqual(wrong_password.data, unknown_email.data)

    def test_login_rejects_inactive_user(self):
        self.create_user(is_active=False)

        response = self.login()

        self.assertEqual(response.status_code, 401)

    def test_refresh_rotates_and_rejects_previous_token(self):
        self.create_user()
        tokens = self.login().data

        refreshed = self.client.post(
            self.refresh_url,
            {'refresh': tokens['refresh']},
            format='json',
        )

        self.assertEqual(refreshed.status_code, 200)
        self.assertIn('access', refreshed.data)
        self.assertNotEqual(tokens['refresh'], refreshed.data['refresh'])
        old_token_response = self.client.post(
            self.refresh_url,
            {'refresh': tokens['refresh']},
            format='json',
        )
        self.assertEqual(old_token_response.status_code, 401)

    def test_refresh_rejects_expired_or_invalid_token(self):
        self.create_user()
        expired = RefreshToken.for_user(User.objects.get(email='person@example.com'))
        expired.set_exp(lifetime=timedelta(seconds=-1))

        expired_response = self.client.post(
            self.refresh_url,
            {'refresh': str(expired)},
            format='json',
        )
        invalid_response = self.client.post(
            self.refresh_url,
            {'refresh': 'not-a-token'},
            format='json',
        )

        self.assertEqual(expired_response.status_code, 401)
        self.assertEqual(invalid_response.status_code, 401)

    def test_logout_blacklists_refresh_token(self):
        self.create_user()
        tokens = self.login().data

        logout_response = self.client.post(
            self.logout_url,
            {'refresh': tokens['refresh']},
            format='json',
        )
        refresh_response = self.client.post(
            self.refresh_url,
            {'refresh': tokens['refresh']},
            format='json',
        )

        self.assertEqual(logout_response.status_code, 204)
        self.assertEqual(logout_response.content, b'')
        self.assertEqual(refresh_response.status_code, 401)

    def test_logout_does_not_invalidate_previously_issued_access_token(self):
        self.create_user()
        tokens = self.login().data
        logout_response = self.client.post(
            self.logout_url,
            {'refresh': tokens['refresh']},
            format='json',
        )
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")

        me_response = self.client.get(self.me_url)

        self.assertEqual(logout_response.status_code, 204)
        self.assertEqual(me_response.status_code, 200)

    def test_logout_rejects_invalid_or_already_revoked_token(self):
        self.create_user()
        refresh = self.login().data['refresh']
        self.client.post(self.logout_url, {'refresh': refresh}, format='json')

        revoked_response = self.client.post(
            self.logout_url,
            {'refresh': refresh},
            format='json',
        )
        invalid_response = self.client.post(
            self.logout_url,
            {'refresh': 'not-a-token'},
            format='json',
        )

        self.assertEqual(revoked_response.status_code, 400)
        self.assertEqual(invalid_response.status_code, 400)

    def test_me_requires_valid_jwt(self):
        self.create_user()

        missing_token = self.client.get(self.me_url)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer invalid-token')
        invalid_token = self.client.get(self.me_url)

        self.assertEqual(missing_token.status_code, 401)
        self.assertEqual(invalid_token.status_code, 401)

    def test_me_returns_only_authenticated_users_public_fields(self):
        user = self.create_user()
        access = self.login().data['access']
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access}')

        response = self.client.get(self.me_url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(response.data),
            {'id', 'email', 'first_name', 'last_name', 'date_joined'},
        )
        self.assertEqual(response.data['id'], str(user.id))
        self.assertEqual(response.data['email'], user.email)
        self.assertNotIn('password', response.data)
        self.assertNotIn('is_superuser', response.data)
        self.assertNotIn('is_staff', response.data)
        self.assertNotIn('groups', response.data)
        self.assertNotIn('user_permissions', response.data)
