# Authentication API

All endpoints use JSON. Tokens are issued by Simple JWT; no authentication
tokens are issued during registration.

## Register

`POST /api/auth/register/`

```json
{
  "email": "player@example.com",
  "password": "A-strong-password-123!",
  "first_name": "Ari",
  "last_name": "Player"
}
```

Returns `201 Created` with the created user's `id`, `email`, `first_name`,
`last_name`, and `date_joined`. Invalid fields, duplicate email, or a weak
password return `400 Bad Request`. Duplicate-address conflicts use a generic
registration error and do not state whether the address is already registered.

## Login

`POST /api/auth/login/`

```json
{
  "email": "player@example.com",
  "password": "A-strong-password-123!"
}
```

Returns `200 OK`:

```json
{
  "access": "<access-token>",
  "refresh": "<refresh-token>"
}
```

Invalid credentials, including credentials for an inactive user, return
`401 Unauthorized` with the same generic message.

## Refresh

`POST /api/auth/refresh/`

```json
{
  "refresh": "<refresh-token>"
}
```

Returns `200 OK` with a new access token and, because rotation is enabled, a
replacement refresh token. The submitted refresh token is blacklisted. Invalid,
expired, or revoked tokens return `401 Unauthorized`.

## Logout

`POST /api/auth/logout/`

```json
{
  "refresh": "<refresh-token>"
}
```

Returns `204 No Content` and blacklists the refresh token. Invalid or already
revoked tokens return `400 Bad Request`.

Logout revokes the refresh token only. Access tokens already issued remain
valid until their expiration time (15 minutes after issuance); clients should
discard them locally after logout.

## Current user

`GET /api/auth/me/`

Send the access token in the `Authorization` header:

```http
Authorization: Bearer <access-token>
```

Returns `200 OK` with the authenticated user's `id`, `email`, `first_name`,
`last_name`, and `date_joined`. Missing or invalid access tokens return
`401 Unauthorized`.

Access tokens are valid for 15 minutes and refresh tokens for 7 days. Clients
should use access tokens for authenticated requests and refresh tokens only at
the refresh endpoint. This version returns JSON tokens; cookie storage and its
CSRF protections are intentionally deferred.
