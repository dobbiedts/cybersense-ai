"""Demo shop: pages work and nothing a visitor types is reflected unescaped."""
import pytest

from conftest import load_service


@pytest.fixture
def shop():
    return load_service("demo-app").app.test_client()


@pytest.mark.parametrize("path", ["/", "/search?q=headphones", "/product?id=2", "/login", "/health", "/shop.css"])
def test_pages_load(shop, path):
    assert shop.get(path).status_code == 200


def test_search_output_is_escaped(shop):
    body = shop.get("/search?q=<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_invalid_product_id(shop):
    assert shop.get("/product?id=abc").status_code == 400
    assert shop.get("/product?id=999").status_code == 404


def test_login_never_succeeds(shop):
    body = shop.post("/login", data={"username": "admin", "password": "admin"}).get_data(as_text=True)
    assert "Invalid username or password" in body