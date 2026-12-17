import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..deps import get_current_user, require_admin
from ..models import User
from ..pagination import PageParams, paginate
from ..schemas import Page, RoleUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])

# Detect type from file *content*, never from the client-supplied name or Content-Type.
def _sniff_image(data: bytes) -> tuple[str, str] | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg", "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    return None


_MEDIA_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp"}


def _avatar_path(filename: str) -> Path:
    return settings.upload_dir / "avatars" / filename


def _remove_avatar(filename: str | None) -> None:
    if filename:
        _avatar_path(filename).unlink(missing_ok=True)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.put("/me/avatar", response_model=UserOut)
async def upload_avatar(
    file: UploadFile,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    limit = settings.max_avatar_bytes
    data = await file.read(limit + 1)  # never read more than limit + 1 bytes
    if len(data) > limit:
        raise HTTPException(413, f"Avatar must be under {limit} bytes")
    kind = _sniff_image(data)
    if kind is None:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Avatar must be a PNG, JPEG or WebP image")
    ext, _ = kind

    (settings.upload_dir / "avatars").mkdir(parents=True, exist_ok=True)
    new_name = f"{uuid.uuid4().hex}{ext}"  # server-generated name: no path traversal
    _avatar_path(new_name).write_bytes(data)

    old = user.avatar_filename
    user.avatar_filename = new_name
    db.commit()
    _remove_avatar(old)
    db.refresh(user)
    return user


@router.delete("/me/avatar", status_code=status.HTTP_204_NO_CONTENT)
def delete_avatar(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    old, user.avatar_filename = user.avatar_filename, None
    db.commit()
    _remove_avatar(old)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{user_id}/avatar")
def get_avatar(user_id: int, db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None or not user.avatar_filename or not _avatar_path(user.avatar_filename).is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No avatar")
    path = _avatar_path(user.avatar_filename)
    return FileResponse(
        path,
        media_type=_MEDIA_TYPES[path.suffix],
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=3600"},
    )


# ---- admin only ----

@router.get("", response_model=Page[UserOut], dependencies=[Depends(require_admin)])
def list_users(params: PageParams = Depends(), db: Session = Depends(get_db)):
    return paginate(db, select(User).order_by(User.id), params)


@router.patch("/{user_id}/role", response_model=UserOut)
def set_role(
    user_id: int,
    data: RoleUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if user_id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Admins cannot change their own role")
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    target.role = data.role
    db.commit()
    db.refresh(target)
    return target


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if user_id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Admins cannot delete themselves")
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    avatar = target.avatar_filename
    db.delete(target)  # cascades to their posts
    db.commit()
    _remove_avatar(avatar)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
