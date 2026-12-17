from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from ..database import get_db
from ..deps import get_current_user
from ..models import Post, User, utcnow
from ..pagination import PageParams, paginate
from ..schemas import Page, PostCreate, PostOut, PostUpdate

router = APIRouter(prefix="/posts", tags=["posts"])


def _get_post(db: Session, post_id: int) -> Post:
    post = db.scalar(select(Post).options(joinedload(Post.author)).where(Post.id == post_id))
    if post is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Post not found")
    return post


def _check_can_modify(post: Post, user: User) -> None:
    if post.author_id != user.id and user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You can only modify your own posts")


@router.get("", response_model=Page[PostOut])
def list_posts(
    params: PageParams = Depends(),
    q: str | None = None,
    author_id: int | None = None,
    db: Session = Depends(get_db),
):
    stmt = select(Post).options(joinedload(Post.author)).order_by(Post.created_at.desc(), Post.id.desc())
    if q:
        stmt = stmt.where(Post.title.ilike(f"%{q}%") | Post.body.ilike(f"%{q}%"))
    if author_id:
        stmt = stmt.where(Post.author_id == author_id)
    return paginate(db, stmt, params)


@router.get("/{post_id}", response_model=PostOut)
def read_post(post_id: int, db: Session = Depends(get_db)):
    return _get_post(db, post_id)


@router.post("", response_model=PostOut, status_code=status.HTTP_201_CREATED)
def create_post(data: PostCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    post = Post(title=data.title, body=data.body, author_id=user.id)
    db.add(post)
    db.commit()
    return _get_post(db, post.id)


@router.patch("/{post_id}", response_model=PostOut)
def update_post(
    post_id: int,
    data: PostUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    post = _get_post(db, post_id)
    _check_can_modify(post, user)
    for field, value in data.model_dump(exclude_none=True).items():
        setattr(post, field, value)
    post.updated_at = utcnow()
    db.commit()
    return _get_post(db, post_id)


@router.delete("/{post_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_post(post_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    post = _get_post(db, post_id)
    _check_can_modify(post, user)
    db.delete(post)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
