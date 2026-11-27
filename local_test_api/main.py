
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field


app = FastAPI(
    title="Z Security Local Test API",
    description="Controlled API environment for testing API discovery.",
    version="1.1.0",
)


# RESPONSE MODELS

class HealthResponse(BaseModel):
    status: str
    service: str


class UserResponse(BaseModel):
    id: int
    name: str
    email: str


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str


class UserUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str


class ProductResponse(BaseModel):
    id: int
    name: str
    price: float


class DeletedUserResponse(BaseModel):
    message: str
    user: UserResponse


# INTENTIONALLY INSECURE LOCAL TEST FIXTURE
# Never use this response model in a real application.

class SecurityTestProfile(BaseModel):
    id: int
    name: str
    email: str
    password_hash: str


# IN-MEMORY DATA

users = {
    1: {"id": 1, "name": "Aarav Shah", "email": "aarav@example.com"},
    2: {"id": 2, "name": "Diya Patel", "email": "diya@example.com"},
    3: {"id": 3, "name": "Kabir Mehta", "email": "kabir@example.com"},
}

products = [
    {"id": 101, "name": "Laptop", "price": 65000},
    {"id": 102, "name": "Keyboard", "price": 2500},
    {"id": 103, "name": "Mouse", "price": 1200},
]


# HEALTH

@app.get("/api/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": "Z Security Local Test API",
    }


# USERS

@app.get("/api/users", response_model=list[UserResponse], tags=["Users"])
async def get_users():
    return list(users.values())


@app.get("/api/users/{user_id}", response_model=UserResponse, tags=["Users"])
async def get_user(user_id: int):
    user = users.get(user_id)

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return user


@app.post(
    "/api/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Users"],
)
async def create_user(user: UserCreate):
    new_id = max(users.keys(), default=0) + 1
    new_user = {"id": new_id, **user.model_dump()}
    users[new_id] = new_user
    return new_user


@app.put("/api/users/{user_id}", response_model=UserResponse, tags=["Users"])
async def update_user(user_id: int, user: UserUpdate):
    if user_id not in users:
        raise HTTPException(status_code=404, detail="User not found")

    updated_user = {"id": user_id, **user.model_dump()}
    users[user_id] = updated_user
    return updated_user


@app.delete(
    "/api/users/{user_id}",
    response_model=DeletedUserResponse,
    tags=["Users"],
)
async def delete_user(user_id: int):
    if user_id not in users:
        raise HTTPException(status_code=404, detail="User not found")

    deleted_user = users.pop(user_id)

    return {
        "message": "User deleted successfully",
        "user": deleted_user,
    }


# PRODUCTS

@app.get(
    "/api/products",
    response_model=list[ProductResponse],
    tags=["Products"],
)
async def get_products():
    return products


@app.get(
    "/api/products/{product_id}",
    response_model=ProductResponse,
    tags=["Products"],
)
async def get_product(product_id: int):
    for product in products:
        if product["id"] == product_id:
            return product

    raise HTTPException(status_code=404, detail="Product not found")


# SECURITY RULE TEST FIXTURE
# Deliberately exposes a synthetic password_hash for SEC-002 testing.

@app.get(
    "/api/security-test/profile",
    response_model=SecurityTestProfile,
    tags=["Security Test"],
    description="Intentionally insecure local fixture for testing SEC-002.",
)
async def security_test_profile():
    return {
        "id": 999,
        "name": "Synthetic Test User",
        "email": "synthetic@example.com",
        "password_hash": "synthetic-test-hash",
    }
