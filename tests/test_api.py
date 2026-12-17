import os
import tempfile
from datetime import datetime, timedelta, timezone

_tmp = tempfile.mkdtemp()
os.environ.update(
    DATABASE_URL=f"sqlite:///{_tmp}/test.db",
    UPLOAD_DIR=f"{_tmp}/uploads",
    SECRET_KEY="x" * 48,
    ADMIN_USERNAME="root",
    ADMIN_PASSWORD="adminpass123",
    MAX_AVATAR_BYTES="1000",
)

import jwt  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 50


@pytest.fixture(scope="module")
def c():
    with TestClient(app) as client:
        yield client


def register(c, name):
    r = c.post("/auth/register", json={"username": name, "email": f"{name}@x.com", "password": "password123"})
    assert r.status_code == 201, r.text
    return r.json()


def login(c, name, pw="password123"):
    r = c.post("/auth/login", data={"username": name, "password": pw})
    return r


def auth(c, name, pw="password123"):
    return {"Authorization": f"Bearer {login(c, name, pw).json()['access_token']}"}


def test_register_login_and_me(c):
    register(c, "alice")
    assert c.post("/auth/register", json={"username": "alice", "email": "a2@x.com", "password": "password123"}).status_code == 409
    assert login(c, "alice", "wrongpass").status_code == 401
    assert login(c, "nobody").status_code == 401
    me = c.get("/users/me", headers=auth(c, "alice")).json()
    assert me["username"] == "alice" and me["role"] == "user" and "hashed_password" not in me


def test_cannot_self_assign_admin(c):
    r = c.post("/auth/register", json={"username": "mallory", "email": "m@x.com", "password": "password123", "role": "admin"})
    assert r.json()["role"] == "user"


def test_weak_input_rejected(c):
    assert c.post("/auth/register", json={"username": "bob", "email": "b@x.com", "password": "short"}).status_code == 422
    assert c.post("/auth/register", json={"username": "b o b", "email": "b@x.com", "password": "password123"}).status_code == 422


def test_bad_tokens_rejected(c):
    assert c.get("/users/me").status_code == 401
    assert c.get("/users/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
    secret = "x" * 48
    expired = jwt.encode({"sub": "1", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, secret, "HS256")
    assert c.get("/users/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    forged = jwt.encode({"sub": "1", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, "wrong" * 10, "HS256")
    assert c.get("/users/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    none_alg = jwt.encode({"sub": "1", "exp": 9999999999}, None, algorithm="none")
    assert c.get("/users/me", headers={"Authorization": f"Bearer {none_alg}"}).status_code == 401


def test_post_crud_and_ownership(c):
    register(c, "carol"); register(c, "dave")
    ha, hb = auth(c, "carol"), auth(c, "dave")
    assert c.post("/posts", json={"title": "t", "body": "b"}).status_code == 401
    post = c.post("/posts", json={"title": "Hello", "body": "World"}, headers=ha).json()
    pid = post["id"]
    assert post["author"]["username"] == "carol" and "email" not in post["author"]
    assert c.get(f"/posts/{pid}").json()["title"] == "Hello"           # public read
    assert c.patch(f"/posts/{pid}", json={"title": "Hacked"}, headers=hb).status_code == 403
    assert c.delete(f"/posts/{pid}", headers=hb).status_code == 403
    assert c.patch(f"/posts/{pid}", json={"title": "Edited"}, headers=ha).json()["title"] == "Edited"
    assert c.delete(f"/posts/{pid}", headers=ha).status_code == 204
    assert c.get(f"/posts/{pid}").status_code == 404


def test_pagination_and_search(c):
    register(c, "erin")
    h = auth(c, "erin")
    for i in range(25):
        c.post("/posts", json={"title": f"Page post {i}", "body": "needle" if i == 3 else "hay"}, headers=h)
    r = c.get("/posts", params={"author_id": 5, "size": 10}).json()
    p1 = c.get("/posts", params={"q": "Page post", "page": 1, "size": 10}).json()
    p3 = c.get("/posts", params={"q": "Page post", "page": 3, "size": 10}).json()
    assert p1["total"] == 25 and p1["pages"] == 3 and len(p1["items"]) == 10 and len(p3["items"]) == 5
    assert p1["items"][0]["title"] == "Page post 24"                    # newest first
    assert c.get("/posts", params={"q": "needle"}).json()["total"] == 1
    assert c.get("/posts", params={"size": 1000}).status_code == 422    # size capped
    assert c.get("/posts", params={"page": 0}).status_code == 422
    assert c.get("/posts", params={"q": "'; DROP TABLE posts;--"}).status_code == 200


def test_admin_powers_and_role_guards(c):
    register(c, "frank")
    hu, ha = auth(c, "frank"), auth(c, "root", "adminpass123")
    assert c.get("/users", headers=hu).status_code == 403
    users = c.get("/users", headers=ha, params={"size": 2}).json()
    assert users["total"] >= 2 and len(users["items"]) == 2
    # admin can delete someone else's post
    pid = c.post("/posts", json={"title": "x", "body": "y"}, headers=hu).json()["id"]
    assert c.delete(f"/posts/{pid}", headers=ha).status_code == 204
    # role changes: user can't, admin can, and it takes effect on the existing token
    fid = c.get("/users/me", headers=hu).json()["id"]
    assert c.patch(f"/users/{fid}/role", json={"role": "admin"}, headers=hu).status_code == 403
    assert c.patch(f"/users/{fid}/role", json={"role": "admin"}, headers=ha).json()["role"] == "admin"
    assert c.get("/users", headers=hu).status_code == 200
    assert c.patch(f"/users/{fid}/role", json={"role": "superuser"}, headers=ha).status_code == 422
    # no self-lockout
    rid = c.get("/users/me", headers=ha).json()["id"]
    assert c.patch(f"/users/{rid}/role", json={"role": "user"}, headers=ha).status_code == 400
    assert c.delete(f"/users/{rid}", headers=ha).status_code == 400


def test_delete_user_cascades_posts(c):
    register(c, "gina")
    hg, ha = auth(c, "gina"), auth(c, "root", "adminpass123")
    gid = c.get("/users/me", headers=hg).json()["id"]
    pid = c.post("/posts", json={"title": "x", "body": "y"}, headers=hg).json()["id"]
    assert c.delete(f"/users/{gid}", headers=ha).status_code == 204
    assert c.get(f"/posts/{pid}").status_code == 404
    assert c.get("/users/me", headers=hg).status_code == 401           # old token dies with the user


def test_avatar_upload_rules(c):
    register(c, "hank")
    h = auth(c, "hank")
    # accepts a real image, ignores claimed filename/type
    r = c.put("/users/me/avatar", files={"file": ("../../evil.php", PNG, "text/html")}, headers=h)
    assert r.status_code == 200 and r.json()["avatar_url"]
    uid = r.json()["id"]
    got = c.get(f"/users/{uid}/avatar")
    assert got.status_code == 200 and got.headers["content-type"] == "image/png" and got.content == PNG
    # rejects non-images even when labelled image/png
    assert c.put("/users/me/avatar", files={"file": ("a.png", b"<?php echo 1; ?>", "image/png")}, headers=h).status_code == 415
    # rejects oversize
    assert c.put("/users/me/avatar", files={"file": ("a.png", PNG + b"0" * 2000, "image/png")}, headers=h).status_code == 413
    # requires auth
    assert c.put("/users/me/avatar", files={"file": ("a.png", PNG, "image/png")}).status_code == 401
    # replacing removes the old file; deleting clears it
    before = set(os.listdir(f"{_tmp}/uploads/avatars"))
    c.put("/users/me/avatar", files={"file": ("a.png", PNG, "image/png")}, headers=h)
    assert len(os.listdir(f"{_tmp}/uploads/avatars")) == len(before)
    assert c.delete("/users/me/avatar", headers=h).status_code == 204
    assert c.get(f"/users/{uid}/avatar").status_code == 404
