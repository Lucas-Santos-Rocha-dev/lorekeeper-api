import logging

from django.db import IntegrityError, transaction
from django.contrib.auth import get_user_model
from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .serializers import (
    LogoutSerializer,
    REGISTRATION_CONFLICT_MESSAGE,
    UserRegistrationSerializer,
    UserSummarySerializer,
)

logger = logging.getLogger(__name__)
User = get_user_model()


class RegisterView(generics.CreateAPIView):
    serializer_class = UserRegistrationSerializer
    permission_classes = (AllowAny,)

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            with transaction.atomic():
                user = serializer.save()
        except IntegrityError as exc:
            email = serializer.validated_data['email']
            if not User.objects.filter(email__iexact=email).exists():
                raise
            logger.warning('Registration rejected due to a database integrity conflict.')
            raise ValidationError({
                'email': [REGISTRATION_CONFLICT_MESSAGE],
            }) from exc
        return Response(
            UserSummarySerializer(user).data,
            status=status.HTTP_201_CREATED,
        )


class LogoutView(APIView):
    permission_classes = (AllowAny,)

    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return Response(status=status.HTTP_204_NO_CONTENT)


class CurrentUserView(generics.RetrieveAPIView):
    serializer_class = UserSummarySerializer
    permission_classes = (IsAuthenticated,)

    def get_object(self):
        return self.request.user
