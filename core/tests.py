from django.test import TestCase
from rest_framework.response import Response
from rest_framework.test import APIClient, APIRequestFactory
from rest_framework.views import APIView


class HealthCheckTests(TestCase):
    def test_health_check_is_public_and_returns_ok(self):
        response = APIClient().get('/api/health/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok'})

    def test_api_views_require_authentication_by_default(self):
        class ProtectedView(APIView):
            def get(self, request):
                return Response({'status': 'private'})

        request = APIRequestFactory().get('/api/protected/')
        response = ProtectedView.as_view()(request)

        self.assertEqual(response.status_code, 401)
