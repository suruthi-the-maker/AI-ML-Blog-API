# Blog API

FastAPI + SQLAlchemy (SQLite by default) REST API with JWT auth, roles, pagination and avatar uploads.

## Run

    pip install -r requirements.txt
    export SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
    export ADMIN_USERNAME=admin ADMIN_PASSWORD='change-me-please'   # optional: seeds the first admin
    uvicorn app.main:app --reload

Interactive docs: http://127.0.0.1:8000/docs  (use the Authorize button after logging in)

## Test

    pytest -q

## Endpoints

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | /auth/register | public | always creates role `user` |
| POST | /auth/login | public | form fields `username`, `password` -> JWT |
| GET | /users/me | logged in | |
| PUT/DELETE | /users/me/avatar | logged in | PNG/JPEG/WebP, max 2 MB |
| GET | /users/{id}/avatar | public | |
| GET | /users?page=&size= | admin | paginated |
| PATCH | /users/{id}/role | admin | `{"role": "user"|"admin"}` |
| DELETE | /users/{id} | admin | cascades to their posts |
| GET | /posts?page=&size=&q=&author_id= | public | newest first, size max 100 |
| GET | /posts/{id} | public | |
| POST | /posts | logged in | |
| PATCH/DELETE | /posts/{id} | owner or admin | |

Paginated responses: `{items, total, page, size, pages}`.

## Security measures

- Passwords hashed with bcrypt; login gives the same error and similar timing for unknown user / wrong password.
- JWT: HS256 pinned on decode (blocks `alg=none`), `exp`+`sub` required, secret from env (min 32 chars).
- Role and user are re-read from the DB on every request, so demotions and deletions take effect immediately.
- Registration ignores any `role` field; the first admin comes from env vars.
- Ownership checks on edit/delete (403 for non-owners unless admin); admins can't demote or delete themselves.
- All queries go through SQLAlchemy (parameterised); input lengths/patterns validated by Pydantic; page size capped.
- Avatars: type detected from file bytes (not filename/Content-Type), size capped while reading, stored under a random server-side name, served with `nosniff`, old file removed on replace.
- Public responses never include email or password hash (posts show only id, username, avatar).

## Before production (not included)

HTTPS, login rate limiting (e.g. slowapi or a reverse proxy), refresh tokens / revocation, PostgreSQL + Alembic migrations,
CORS config for your frontend, optional image re-encoding (Pillow) and object storage (S3) for avatars.
