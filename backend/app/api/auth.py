from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.models import User, AuditLog
from backend.app.schemas import UserCreate, UserResponse, Token
from backend.app.security import (
    get_password_hash, 
    verify_password, 
    create_access_token, 
    get_current_user,
    RoleChecker
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(user_in: UserCreate, db: Session = Depends(get_db)):
    """Register a new analyst account. First account is granted Admin role."""
    # Check if user already exists
    existing_user = db.query(User).filter(
        (User.username == user_in.username) | (User.email == user_in.email)
    ).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already registered"
        )

    # Determine role (if no users, make Admin; otherwise check permissions)
    user_count = db.query(User).count()
    role = user_in.role if user_count > 0 else "Admin"

    # Save user
    hashed_pwd = get_password_hash(user_in.password)
    user = User(
        username=user_in.username,
        email=user_in.email,
        hashed_password=hashed_pwd,
        role=role
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # Log action
    audit = AuditLog(
        user_id=None,  # system signup
        action=f"User registered: {user.username} (Role: {user.role})",
        target_table="users",
        details={"username": user.username, "role": user.role}
    )
    db.add(audit)
    db.commit()

    return user

@router.post("/login", response_model=Token)
def login_user(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """Authenticate credentials and return JWT token."""
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Token payload
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role}
    )

    # Log action
    audit = AuditLog(
        user_id=user.id,
        action="User logged in successfully",
        target_table="users"
    )
    db.add(audit)
    db.commit()

    return {
        "access_token": access_token, 
        "token_type": "bearer",
        "username": user.username,
        "role": user.role
    }

@router.get("/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_user)):
    """Retrieve details of the logged-in analyst."""
    return current_user
